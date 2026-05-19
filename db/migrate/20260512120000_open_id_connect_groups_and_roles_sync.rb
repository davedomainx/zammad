# Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

class OpenIdConnectGroupsAndRolesSync < ActiveRecord::Migration[7.2]
  def change
    # return if it's a new setup
    return if !Setting.exists?(name: 'system_init_done')

    setting = Setting.find_by(name: 'auth_openid_connect_credentials')
    return if setting.nil?

    new_fields = [
      {
        display: 'Roles claim',
        null:    true,
        name:    'roles_claim',
        tag:     'input',
        help:    'Name of the ID-token claim that lists the user\'s roles. Supports dotted paths (e.g. "realm_access.roles" for Keycloak). Leave empty to disable role sync.',
      },
      {
        display: 'Groups claim',
        null:    true,
        name:    'groups_claim',
        tag:     'input',
        help:    'Name of the ID-token claim that lists the user\'s groups. Supports dotted paths. Leave empty to disable group sync.',
      },
      {
        display:   'Sync roles on every login',
        null:      true,
        default:   true,
        name:      'sync_roles',
        tag:       'select',
        options:   {
          true  => 'yes',
          false => 'no',
        },
        translate: true,
        help:      'When enabled, the user\'s Zammad roles are recalculated from the roles claim on every login.',
      },
      {
        display:   'Sync groups on every login',
        null:      true,
        default:   true,
        name:      'sync_groups',
        tag:       'select',
        options:   {
          true  => 'yes',
          false => 'no',
        },
        translate: true,
        help:      'When enabled, the user\'s Zammad group memberships are recalculated from the groups claim on every login.',
      },
      {
        display:   'Sync mode',
        null:      true,
        default:   'authoritative',
        name:      'sync_mode',
        tag:       'select',
        options:   {
          'authoritative' => 'authoritative (Keycloak wins, locally-added memberships removed)',
          'additive'      => 'additive (only add memberships, never remove)',
        },
        translate: true,
        help:      'How OIDC claims interact with existing Zammad role / group memberships.',
      },
      {
        display:   'Unknown role handling',
        null:      true,
        default:   'skip',
        name:      'unknown_role_handling',
        tag:       'select',
        options:   {
          'skip' => 'skip & log warning',
          'fail' => 'refuse login',
        },
        translate: true,
        help:      'What to do if a value in the roles claim does not match any active Zammad role.',
      },
      {
        display:   'Unknown group handling',
        null:      true,
        default:   'skip',
        name:      'unknown_group_handling',
        tag:       'select',
        options:   {
          'skip' => 'skip & log warning',
          'fail' => 'refuse login',
        },
        translate: true,
        help:      'What to do if a value in the groups claim does not match any active Zammad group.',
      },
      {
        display: 'Role map',
        null:    true,
        name:    'role_map',
        tag:     'textarea',
        help:    'Optional translation from claim values to Zammad role names, one per line, format: claim_value=Zammad Role Name. Lines starting with # are ignored. Unmapped values are used verbatim.',
      },
      {
        display: 'Group map',
        null:    true,
        name:    'group_map',
        tag:     'textarea',
        help:    'Optional translation from claim values to Zammad group names, one per line, format: claim_value=Zammad Group Name. Lines starting with # are ignored. Unmapped values are used verbatim.',
      },
      {
        display:   'Group access level',
        null:      true,
        default:   'full',
        name:      'group_access_level',
        tag:       'select',
        options:   {
          'read'     => 'read',
          'create'   => 'create',
          'change'   => 'change',
          'overview' => 'overview',
          'full'     => 'full',
        },
        translate: true,
        help:      'Access level granted on Zammad groups that are matched from the groups claim.',
      },
    ]

    existing_field_names = setting.options[:form].map { |f| f[:name].to_s }
    new_fields.each do |field|
      next if existing_field_names.include?(field[:name])

      setting.options[:form].push(field)
    end

    setting.save!
  end
end
