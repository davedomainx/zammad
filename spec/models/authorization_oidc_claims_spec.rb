# Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

require 'rails_helper'

# Integration: verify that the Authorization model invokes the OIDC claim sync
# service in both login paths (existing-link find_from_hash, and new-link
# create_from_hash) and only when the provider is openid_connect.
RSpec.describe Authorization, 'OIDC claim sync', type: :model do
  let(:agent_role)    { Role.find_by(name: 'Agent') }
  let(:customer_role) { Role.find_by(name: 'Customer') }

  let(:credentials) do
    {
      'identifier'             => 'zammad',
      'issuer'                 => 'https://idp.example.com/realms/zammad',
      'roles_claim'            => 'roles',
      'groups_claim'           => 'groups',
      'sync_roles'             => true,
      'sync_groups'            => false,
      'sync_mode'              => 'authoritative',
      'unknown_role_handling'  => 'skip',
      'unknown_group_handling' => 'skip',
      'group_access_level'     => 'full',
    }
  end

  before do
    Setting.set('auth_openid_connect_credentials', credentials)
    Setting.set('auth_third_party_auto_link_at_inital_login', true)
    Setting.set('auth_openid_connect', true)
  end

  let(:auth_uid) { SecureRandom.uuid }
  let(:auth_hash) do
    {
      'provider'    => 'openid_connect',
      'uid'         => auth_uid,
      'info'        => { 'email' => "#{auth_uid}@example.com", 'name' => 'Test User' },
      'credentials' => { 'token' => 'tk', 'secret' => 's', 'id_token' => 'eyJhbGciOiJIUzI1NiJ9.x.y' },
      'extra'       => { 'raw_info' => { 'roles' => %w[Agent] } },
    }
  end

  describe '.create_from_hash (new account)' do
    it 'applies role claims for new openid_connect users' do
      authorization = described_class.create_from_hash(auth_hash)
      expect(authorization.user.reload.roles.pluck(:name)).to contain_exactly('Agent')
    end

    it 'does not apply claims for non-OIDC providers' do
      saml_hash = auth_hash.merge('provider' => 'saml')
      expect(Service::Auth::Oidc::ApplyClaims).not_to receive(:new)
      described_class.create_from_hash(saml_hash)
    end

    context 'when unknown_role_handling = fail and a claim role is missing' do
      let(:credentials) { super().merge('unknown_role_handling' => 'fail') }
      let(:auth_hash) do
        super().tap { |h| h['extra']['raw_info']['roles'] = %w[NoSuchRole] }
      end

      it 'raises AccountError to fail the login' do
        expect { described_class.create_from_hash(auth_hash) }
          .to raise_error(Authorization::Provider::AccountError)
      end
    end
  end

  describe '.find_from_hash (returning user)' do
    let!(:existing_user) { create(:user, login: auth_uid, email: "#{auth_uid}@example.com", roles: [customer_role]) }
    let!(:existing_auth) do
      described_class.create!(
        user:     existing_user,
        uid:      auth_uid,
        username: auth_uid,
        provider: 'openid_connect',
        token:    'old',
        secret:   'old',
      )
    end

    it 'reapplies role claims on every login' do
      expect(existing_user.roles.pluck(:name)).to contain_exactly('Customer')
      described_class.find_from_hash(auth_hash)
      expect(existing_user.reload.roles.pluck(:name)).to contain_exactly('Agent')
    end
  end
end
