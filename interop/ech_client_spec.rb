# encoding: ascii-8bit
# frozen_string_literal: true

require_relative 'spec_helper'

FIXTURES_DIR = __dir__ + '/../spec/fixtures'
PORT = 14433

RSpec.describe Client do
  # accepted [Boolean] Is ECH accepted?
  # opt [String] openssl s_server options
  # echconfig [String] ECHConfig file path
  # settings [Hash] TTTLS13::Client settings
  testcases = [
    [
      true,
      '',
      'echconfig.pem',
      {}
    ],
    [
      true,
      '-groups P-256',
      'echconfig.pem',
      {
        supported_groups: [NamedGroup::X25519, NamedGroup::SECP256R1],
        key_share_groups: [NamedGroup::X25519]
      }
    ],
    [
      false,
      '',
      'echconfig_ech_rejected.pem',
      {}
    ]
  ]
  testcases.each do |accepted, opt, echconfig, settings|
    context 'client interop with ECH' do
      before do
        cmd = 'openssl s_server ' \
              + '-cert /tmp/rsa_rsa.crt ' \
              + '-key /tmp/rsa_rsa.key ' \
              + '-ech_key /tmp/echkey.pem ' \
              + '-tls1_3 ' \
              + '-www ' \
              + '-quiet ' \
              + "-accept #{PORT} " \
              + opt
        pid = spawn('docker run ' \
                    + '--init ' \
                    + '--rm ' \
                    + "--volume #{FIXTURES_DIR}:/tmp " \
                    + "--publish #{PORT}:#{PORT} " \
                    + 'thekuwayama/openssl ' + cmd)
        Process.detach(pid)

        wait_to_listen('127.0.0.1', PORT, ENV['SPEC_VERBOSE'])
      end

      let(:client) do
        hostname = 'localhost'
        @socket = TCPSocket.new(hostname, PORT)
        settings[:ca_file] = FIXTURES_DIR + '/rsa_ca.crt'
        settings[:ech_config] = parse_echconfigs_pem(
          File.read(FIXTURES_DIR + '/' + echconfig)
        ).first
        settings[:ech_hpke_cipher_suites] =
          STANDARD_CLIENT_ECH_HPKE_SYMMETRIC_CIPHER_SUITES
        Client.new(@socket, hostname, **settings)
      end

      after do
        @socket.close
        `docker ps -ql | xargs docker stop`
      end

      if accepted
        it "should accept ECH with openssl s_server ...#{opt}" do
          expect { client.connect }.to_not raise_error
          expect(client.rejected_ech?).to be false
          expect { client.write("GET / HTTP/1.0\r\n\r\n") }.to_not raise_error
          expect(client.read).to include "HTTP/1.0 200 ok\r\n"
          expect { client.close }.to_not raise_error
        end
      else
        it "should reject ECH with openssl s_server ...#{opt}" do
          expect { client.connect }.to_not raise_error
          expect(client.rejected_ech?).to be true
          expect(client.retry_configs).to_not be_empty
        end
      end
    end
  end
end
