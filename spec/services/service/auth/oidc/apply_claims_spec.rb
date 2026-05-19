# Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

require 'rails_helper'

RSpec.describe Service::Auth::Oidc::ApplyClaims, type: :service do
  let(:agent_role)    { Role.find_by(name: 'Agent') }
  let(:customer_role) { Role.find_by(name: 'Customer') }
  let(:admin_role)    { Role.find_by(name: 'Admin') }

  let(:support_group) { Group.find_or_create_by!(name: 'Support') }
  let(:billing_group) { Group.find_or_create_by!(name: 'Billing') }

  # Start every user as a customer (no group access permission). Tests that
  # exercise group sync upgrade the user via the roles claim.
  let(:user) { create(:user, roles: [customer_role]) }

  let(:credentials) do
    {
      'roles_claim'            => 'roles',
      'groups_claim'           => 'groups',
      'sync_roles'             => true,
      'sync_groups'            => true,
      'sync_mode'              => 'authoritative',
      'unknown_role_handling'  => 'skip',
      'unknown_group_handling' => 'skip',
      'role_map'               => nil,
      'group_map'              => nil,
      'group_access_level'     => 'full',
    }
  end

  let(:auth_hash) do
    {
      'provider' => 'openid_connect',
      'uid'      => 'user-123',
      'info'     => { 'email' => user.email },
      'extra'    => { 'raw_info' => raw_info },
    }
  end

  let(:raw_info) { { 'roles' => [], 'groups' => [] } }

  subject(:service) { described_class.new(user: user, auth_hash: auth_hash, credentials: credentials) }

  describe '#execute' do
    context 'when both sync_roles and sync_groups are disabled' do
      let(:credentials) { super().merge('sync_roles' => false, 'sync_groups' => false) }

      it 'returns the user without changes' do
        expect { service.execute }.not_to change { user.reload.roles.pluck(:name).sort }
      end
    end

    context 'when no claim names are configured' do
      let(:credentials) { super().merge('roles_claim' => '', 'groups_claim' => '') }

      it 'is a no-op even with sync flags on' do
        expect { service.execute }.not_to change { user.reload.roles.pluck(:name).sort }
      end
    end
  end

  describe 'role sync' do
    let(:raw_info) { { 'roles' => %w[Agent], 'groups' => [] } }

    context 'with authoritative sync_mode' do
      it 'replaces the user roles with those resolved from claims' do
        service.execute
        expect(user.reload.roles.pluck(:name)).to contain_exactly('Agent')
      end
    end

    context 'with additive sync_mode' do
      let(:credentials) { super().merge('sync_mode' => 'additive') }

      it 'adds without removing existing roles' do
        service.execute
        expect(user.reload.roles.pluck(:name)).to contain_exactly('Agent', 'Customer')
      end
    end

    context 'with a role_map translation' do
      let(:raw_info) { { 'roles' => %w[support_staff], 'groups' => [] } }
      let(:credentials) { super().merge('role_map' => "support_staff=Agent\n# comment line\nother=Customer") }

      it 'translates claim values before lookup' do
        service.execute
        expect(user.reload.roles.pluck(:name)).to contain_exactly('Agent')
      end
    end

    context 'when the roles claim is a single comma-separated string' do
      let(:raw_info) { { 'roles' => 'Agent,Admin', 'groups' => [] } }

      it 'splits and applies each value' do
        service.execute
        expect(user.reload.roles.pluck(:name)).to contain_exactly('Agent', 'Admin')
      end
    end

    context 'with a dotted claim path (Keycloak realm_access.roles)' do
      let(:credentials) { super().merge('roles_claim' => 'realm_access.roles') }
      let(:raw_info) do
        {
          'realm_access' => { 'roles' => %w[Agent] },
          'groups'       => [],
        }
      end

      it 'descends the path' do
        service.execute
        expect(user.reload.roles.pluck(:name)).to contain_exactly('Agent')
      end
    end

    context 'when a role claim has no matching Zammad role' do
      let(:raw_info) { { 'roles' => %w[Agent NonExistentRole], 'groups' => [] } }

      context 'with unknown_role_handling = skip' do
        it 'logs a warning and applies the known roles' do
          allow(Rails.logger).to receive(:warn)
          service.execute
          expect(user.reload.roles.pluck(:name)).to contain_exactly('Agent')
          expect(Rails.logger).to have_received(:warn).at_least(:once)
        end
      end

      context 'with unknown_role_handling = fail' do
        let(:credentials) { super().merge('unknown_role_handling' => 'fail') }

        it 'raises UnknownValueError' do
          expect { service.execute }.to raise_error(described_class::UnknownValueError, /NonExistentRole/)
        end
      end
    end

    context 'when assigning roles would remove the last admin' do
      let(:user) { create(:user, roles: [admin_role]) }
      let(:raw_info) { { 'roles' => %w[Customer], 'groups' => [] } }

      before { allow(User).to receive(:admin_user_exists?).and_return(false) }

      it 'logs and leaves existing roles intact rather than failing the login' do
        expect(Rails.logger).to receive(:error).at_least(:once)
        expect { service.execute }.not_to raise_error
        expect(user.reload.roles.pluck(:name)).to include('Admin')
      end
    end
  end

  describe 'group sync' do
    let(:user)     { create(:user, roles: [agent_role]) }
    let(:raw_info) { { 'roles' => %w[Agent], 'groups' => %w[Support] } }

    before { support_group }

    context 'with authoritative sync_mode' do
      let(:user) { create(:user, roles: [agent_role], groups: [billing_group]) }

      it 'replaces the user groups with those resolved from claims' do
        service.execute
        expect(user.reload.group_names_access_map.keys).to contain_exactly('Support')
      end
    end

    context 'with additive sync_mode' do
      let(:user)        { create(:user, roles: [agent_role], groups: [billing_group]) }
      let(:credentials) { super().merge('sync_mode' => 'additive') }

      it 'preserves existing memberships while adding new ones' do
        service.execute
        expect(user.reload.group_names_access_map.keys).to contain_exactly('Support', 'Billing')
      end
    end

    context 'with group_access_level = read' do
      let(:credentials) { super().merge('group_access_level' => 'read') }

      it 'applies the configured access level' do
        service.execute
        expect(user.reload.group_names_access_map).to eq('Support' => 'read')
      end
    end

    context 'with a group_map translation' do
      let(:raw_info)    { { 'roles' => %w[Agent], 'groups' => %w[de_support] } }
      let(:credentials) { super().merge('group_map' => 'de_support=Support') }

      it 'translates claim values before lookup' do
        service.execute
        expect(user.reload.group_names_access_map.keys).to contain_exactly('Support')
      end
    end

    context 'when a group claim has no matching Zammad group' do
      let(:raw_info) { { 'roles' => %w[Agent], 'groups' => %w[Support NoSuchGroup] } }

      context 'with unknown_group_handling = skip' do
        it 'applies the known groups and logs a warning' do
          allow(Rails.logger).to receive(:warn)
          service.execute
          expect(user.reload.group_names_access_map.keys).to contain_exactly('Support')
          expect(Rails.logger).to have_received(:warn).at_least(:once)
        end
      end

      context 'with unknown_group_handling = fail' do
        let(:credentials) { super().merge('unknown_group_handling' => 'fail') }

        it 'raises UnknownValueError' do
          expect { service.execute }.to raise_error(described_class::UnknownValueError, /NoSuchGroup/)
        end
      end
    end

    context 'when the user has no ticket.agent permission after role sync' do
      let(:user)     { create(:user, roles: [customer_role]) }
      let(:raw_info) { { 'roles' => %w[Customer], 'groups' => %w[Support] } }

      it 'skips group sync without raising' do
        expect(Rails.logger).to receive(:info).at_least(:once)
        expect { service.execute }.not_to raise_error
        expect(user.reload.group_names_access_map).to be_empty
      end
    end
  end

  describe 'configuration parsing' do
    it 'tolerates symbol and string keys equally' do
      service_with_symbols = described_class.new(
        user:        user,
        auth_hash:   auth_hash,
        credentials: credentials.symbolize_keys,
      )
      expect { service_with_symbols.execute }.not_to raise_error
    end

    it 'ignores blank and comment lines in maps' do
      mapping = "\n# this is a comment\nfoo=Agent\n\n  \nbar = Admin \n"
      parsed  = described_class.new(user: user, auth_hash: auth_hash, credentials: credentials)
                              .send(:parse_translation_map, mapping)
      expect(parsed).to eq('foo' => 'Agent', 'bar' => 'Admin')
    end

    it 'rejects unsupported sync_mode values' do
      bad = described_class.new(user: user, auth_hash: auth_hash, credentials: credentials.merge('sync_mode' => 'nope', 'roles_claim' => 'roles'))
      expect { bad.send(:sync_mode) }.to raise_error(ArgumentError, /nope/)
    end
  end
end
