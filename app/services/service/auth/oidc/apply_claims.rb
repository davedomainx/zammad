# Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

# Applies Zammad role and group memberships to a user based on claims received
# from an OpenID Connect provider during the OmniAuth callback.
#
# Reads configuration from the `auth_openid_connect_credentials` Setting:
#
#   - `roles_claim`  / `groups_claim`         : claim names in the ID token
#   - `sync_roles`   / `sync_groups`          : enable per-attribute sync
#   - `sync_mode`                             : 'authoritative' | 'additive'
#   - `unknown_role_handling`                 : 'skip' | 'fail'
#   - `unknown_group_handling`                : 'skip' | 'fail'
#   - `role_map`     / `group_map`            : optional newline-separated
#                                               `claim_value=zammad_name` lines
#   - `group_access_level`                    : access level applied to mapped
#                                               groups (default 'full')
class Service::Auth::Oidc::ApplyClaims < Service::Base

  attr_reader :user, :auth_hash, :credentials

  # @param user        [User]   the user whose memberships will be reconciled
  # @param auth_hash   [Hash]   the OmniAuth auth hash (must contain
  #                             `'extra' => { 'raw_info' => {...} }`)
  # @param credentials [Hash, nil] override of the `auth_openid_connect_credentials`
  #                             setting (useful for tests; default reads Setting)
  def initialize(user:, auth_hash:, credentials: nil)
    super()
    @user        = user
    @auth_hash   = auth_hash || {}
    @credentials = (credentials || Setting.get('auth_openid_connect_credentials') || {}).with_indifferent_access
  end

  def execute
    return user if user.blank?
    return user if !sync_roles? && !sync_groups?

    sync_user_roles  if sync_roles?
    sync_user_groups if sync_groups?

    user
  end

  # Raised when a claim references a Role or Group that does not exist in
  # Zammad and `unknown_*_handling` is configured to `fail`. The OmniAuth
  # callback should treat this as an authentication failure.
  class UnknownValueError < StandardError; end

  private

  # ---------- Configuration helpers ----------

  def sync_roles?
    truthy?(credentials['sync_roles']) && credentials['roles_claim'].to_s.present?
  end

  def sync_groups?
    truthy?(credentials['sync_groups']) && credentials['groups_claim'].to_s.present?
  end

  def sync_mode
    mode = credentials['sync_mode'].to_s.presence || 'authoritative'
    return mode if %w[authoritative additive].include?(mode)

    raise ArgumentError, "Invalid sync_mode '#{mode}' (expected 'authoritative' or 'additive')"
  end

  def role_handling
    strategy = credentials['unknown_role_handling'].to_s.presence || 'skip'
    %w[skip fail].include?(strategy) ? strategy : 'skip'
  end

  def group_handling
    strategy = credentials['unknown_group_handling'].to_s.presence || 'skip'
    %w[skip fail].include?(strategy) ? strategy : 'skip'
  end

  def group_access_level
    credentials['group_access_level'].to_s.presence || 'full'
  end

  def role_translations
    @role_translations ||= parse_translation_map(credentials['role_map'])
  end

  def group_translations
    @group_translations ||= parse_translation_map(credentials['group_map'])
  end

  # Parses a multi-line "claim_value=zammad_name" textarea value into a Hash.
  # Lines that are blank, start with '#', or have no '=' separator are ignored.
  def parse_translation_map(raw)
    return {} if raw.blank?

    raw.to_s.lines.each_with_object({}) do |line, h|
      stripped = line.strip
      next if stripped.blank? || stripped.start_with?('#')

      key, value = stripped.split('=', 2).map { |part| part&.strip }
      h[key] = value if key.present? && value.present?
    end
  end

  def truthy?(value)
    ActiveModel::Type::Boolean.new.cast(value)
  end

  # ---------- Claim extraction ----------

  def raw_info
    @raw_info ||= auth_hash.dig('extra', 'raw_info') || {}
  end

  # Reads a claim from the ID token's raw_info, tolerating string/symbol keys
  # and dotted paths (`realm_access.roles`). Returns the value as an Array of
  # stripped non-blank strings, splitting comma-separated single strings on the
  # way out.
  def claim_values(claim_name)
    return [] if claim_name.blank?

    value = dig_claim(raw_info, claim_name)
    Array.wrap(value)
      .flat_map { |v| v.is_a?(String) ? v.split(',') : v }
      .map { |v| v.to_s.strip }
      .compact_blank
      .uniq
  end

  def dig_claim(hash, claim_name)
    parts = claim_name.to_s.split('.')
    parts.inject(hash) do |memo, part|
      return nil unless memo.is_a?(Hash) || memo.is_a?(ActionController::Parameters)

      memo[part] || memo[part.to_sym]
    end
  end

  # ---------- Role sync ----------

  def sync_user_roles
    desired = resolve_roles(translate(claim_values(credentials['roles_claim']), role_translations))

    case sync_mode
    when 'authoritative'
      assign_roles(desired)
    when 'additive'
      assign_roles((user.roles.to_a | desired).uniq)
    end
  end

  def assign_roles(roles)
    user.roles = roles
  rescue Exceptions::UnprocessableEntity, RuntimeError => e
    # Triggered by Zammad's role HABTM callbacks, e.g. last_admin_check_by_role
    # or validate_roles. We refuse to fail authentication for these; instead we
    # log and leave the user's existing roles in place.
    Rails.logger.error { "OpenID Connect role sync for user '#{user.login}' refused by Zammad: #{e.message}. Keeping existing roles." }
  end

  def resolve_roles(names)
    names.filter_map do |name|
      role = Role.lookup(name: name)
      if role.nil? || !role.active
        handle_unknown(role_handling, "OpenID Connect: role '#{name}' from claim not found or inactive")
        next
      end
      role
    end
  end

  # ---------- Group sync ----------

  def sync_user_groups
    unless user.respond_to?(:group_names_access_map=)
      Rails.logger.warn { "OpenID Connect: user '#{user.login}' does not support group memberships; skipping group sync." }
      return
    end

    unless user.permissions?('ticket.agent')
      Rails.logger.info { "OpenID Connect: user '#{user.login}' lacks ticket.agent permission after role sync; skipping group sync." }
      return
    end

    desired_groups = resolve_groups(translate(claim_values(credentials['groups_claim']), group_translations))
    desired_map = desired_groups.each_with_object({}) { |g, h| h[g.name] = group_access_level }

    case sync_mode
    when 'authoritative'
      user.group_names_access_map = desired_map
    when 'additive'
      merged = user.group_names_access_map.dup
      desired_map.each do |name, access|
        merged[name] = Array(merged[name] || []).push(access).uniq
        merged[name] = merged[name].first if merged[name].size == 1
      end
      user.group_names_access_map = merged
    end
  rescue Exceptions::UnprocessableEntity => e
    Rails.logger.error { "OpenID Connect group sync for user '#{user.login}' refused by Zammad: #{e.message}. Keeping existing groups." }
  end

  def resolve_groups(names)
    names.filter_map do |name|
      group = Group.lookup(name: name)
      if group.nil? || !group.active
        handle_unknown(group_handling, "OpenID Connect: group '#{name}' from claim not found or inactive")
        next
      end
      group
    end
  end

  # ---------- Shared helpers ----------

  def translate(values, map)
    return values if map.blank?

    values.map { |v| map[v] || v }
  end

  def handle_unknown(strategy, message)
    case strategy
    when 'skip'
      Rails.logger.warn { "#{message} (skipping)." }
    when 'fail'
      Rails.logger.error { message }
      raise UnknownValueError, message
    end
  end
end
