# encoding: ascii-8bit
# frozen_string_literal: true

require_relative 'spec_helper'
using Refinements

RSpec.describe ECHClientHello do
  context 'valid ECHClientHello outer binary' do
    let(:extension) do
      ECHClientHello.deserialize(TESTBINARY_ECH_OUTER)
    end

    it 'should generate valid object' do
      expect(extension.extension_type)
        .to eq ExtensionType::ENCRYPTED_CLIENT_HELLO
      expect(extension.type).to eq ECHClientHelloType::OUTER
      expect(extension.cipher_suite.kdf_id.uint16).to eq 1
      expect(extension.cipher_suite.aead_id.uint16).to eq 1
      expect(extension.config_id).to eq 32
      expect(extension.enc.length).to eq 32
      expect(extension.payload.length).to eq 239
    end

    it 'should be serialized' do
      expect(extension.serialize)
        .to eq ExtensionType::ENCRYPTED_CLIENT_HELLO \
               + 281.to_uint16 \
               + ECHClientHelloType::OUTER \
               + 1.to_uint16 \
               + 1.to_uint16 \
               + 32.to_uint8 \
               + extension.enc.prefix_uint16_length \
               + extension.payload.prefix_uint16_length
    end
  end

  context 'valid ECHClientHello inner binary' do
    let(:extension) do
      ECHClientHello.deserialize(TESTBINARY_ECH_INNER)
    end

    it 'should generate valid object' do
      expect(extension.extension_type)
        .to eq ExtensionType::ENCRYPTED_CLIENT_HELLO
      expect(extension.type).to eq ECHClientHelloType::INNER
    end

    it 'should be serialized' do
      expect(extension.serialize)
        .to eq ExtensionType::ENCRYPTED_CLIENT_HELLO \
               + 1.to_uint16 \
               + ECHClientHelloType::INNER \
    end
  end

  context 'valid ECHEncryptedExtensions binary' do
    let(:extension) do
      ECHEncryptedExtensions.deserialize(TESTBINARY_ECH_EE)
    end

    it 'should generate valid object' do
      expect(extension.extension_type)
        .to eq ExtensionType::ENCRYPTED_CLIENT_HELLO
      expect(extension.retry_configs.is_a?(Array)).to be_truthy
      expect(extension.retry_configs.length).to eq 1
      expect(extension.retry_configs.first.is_a?(ECHConfig)).to be_truthy
    end
  end

  context 'invalid ECHEncryptedExtensions binary' do
    let(:malformed) do
      "\xfe\x0d\x00\x02\xaa\xbb".prefix_uint16_length
    end

    it 'should NOT be deserialized' do
      expect { ECHEncryptedExtensions.deserialize(malformed) }
        .to raise_error(ErrorAlerts, 'decode_error')
      expect { ECHEncryptedExtensions.deserialize('') }
        .to raise_error(ErrorAlerts, 'decode_error')
      expect { ECHEncryptedExtensions.deserialize("\x00\x01") }
        .to raise_error(ErrorAlerts, 'decode_error')
    end
  end

  context 'valid ECHHelloRetryRequest binary' do
    let(:extension) do
      ECHHelloRetryRequest.deserialize(TESTBINARY_ECH_HRR)
    end

    it 'should generate valid object' do
      expect(extension.extension_type)
        .to eq ExtensionType::ENCRYPTED_CLIENT_HELLO
      expect(extension.confirmation).to eq "\x00" * 8
    end
  end

  context 'invalid ECHHelloRetryRequest binary' do
    it 'should NOT be deserialized' do
      expect { ECHHelloRetryRequest.deserialize("\x00" * 7) }
        .to raise_error(ErrorAlerts, 'decode_error')
      expect { ECHHelloRetryRequest.deserialize("\x00" * 9) }
        .to raise_error(ErrorAlerts, 'decode_error')
      expect { ECHHelloRetryRequest.deserialize('') }
        .to raise_error(ErrorAlerts, 'decode_error')
    end
  end

  context 'EncodedClientHelloInner length' do
    let(:server_name) do
      'localhost'
    end

    let(:client) do
      Client.new(nil, server_name)
    end

    let(:maximum_name_length) do
      0
    end

    let(:encoded) do
      extensions, = client.send(:gen_ch_extensions)
      inner_ech = Message::Extension::ECHClientHello.new_inner
      Message::ClientHello.new(
        legacy_session_id: '',
        cipher_suites: CipherSuites.new(DEFAULT_CH_CIPHER_SUITES),
        extensions: extensions.merge(
          Message::ExtensionType::ENCRYPTED_CLIENT_HELLO => inner_ech
        )
      )
    end

    let(:padding_encoded_ch_inner) do
      ECH.padding_encoded_ch_inner(
        encoded.serialize[4..],
        server_name.length,
        maximum_name_length
      )
    end

    it 'should be equal placeholder_encoded_ch_inner_len' do
      expect(ECH.placeholder_encoded_ch_inner_len)
        .to eq padding_encoded_ch_inner.length
    end
  end

  context 'padding_encoded_ch_inner' do
    def padding(s_len, server_name_length, maximum_name_length)
      ECH.padding_encoded_ch_inner(
        "\x01" * s_len,
        server_name_length,
        maximum_name_length
      )
    end

    it 'should pad the entire message to a multiple of 32' do
      [
        [105, 5, 32],
        [125, 25, 32],
        [473, 9, 0],
        [473, 9, 64],
        [473, 9, 128],
        [100, 0, 32],
        [100, 40, 32]
      ].each do |sl, d, m|
        expect(padding(sl, d, m).length % 32).to eq 0
      end
    end

    it 'should add padding for server_name before rounding up' do
      expect(padding(473, 9, 32).length).to eq 512
      expect(padding(473, 9, 64).length).to eq 544
      expect(padding(473, 9, 128).length).to eq 608
    end

    it 'should hide the length of server_name within maximum_name_length' do
      expect(padding(105, 5, 32).length).to eq 160
      expect(padding(125, 25, 32).length).to eq 160
    end

    it 'should add maximum_name_length + 9 without server_name' do
      expect(padding(100, 0, 32).length).to eq 160
      expect(padding(119, 0, 0).length).to eq 128
      expect(padding(120, 0, 0).length).to eq 160
    end

    it 'should not add padding if already padded' do
      expect(padding(128, 32, 32).length).to eq 128
    end

    it 'should keep the input and pad with zeros' do
      s = "\x01" * 105
      padded = ECH.padding_encoded_ch_inner(s, 5, 32)
      expect(padded).to start_with s
      expect(padded[s.length..]).to eq "\x00" * (padded.length - s.length)
    end
  end

  context 'offer_ech' do
    let(:key) do
      OpenSSL::PKey.generate_key('X25519')
    end

    let(:inner) do
      Message::ClientHello.new(
        cipher_suites: CipherSuites.new([CipherSuite::TLS_AES_128_GCM_SHA256]),
        extensions: Message::Extensions.new(
          [
            Message::Extension::ServerName.new('example.com'),
            Message::Extension::ECHClientHello.new_inner
          ]
        )
      )
    end

    def ech_config_with(cipher_suite)
      hkc = ECHConfig::ECHConfigContents::HpkeKeyConfig
      ECHConfig.new(
        "\xfe\x0d",
        ECHConfig::ECHConfigContents.new(
          hkc.new(
            0,
            hkc::HpkeKemId.new(0x0020),
            hkc::HpkePublicKey.new(key.raw_public_key),
            [cipher_suite]
          ),
          32,
          'localhost',
          ECHConfig::ECHConfigContents::Extensions.new([])
        )
      )
    end

    def offer_and_open(aead_id)
      hscs = ECHConfig::ECHConfigContents::HpkeKeyConfig::HpkeSymmetricCipherSuite
      cs = hscs.new(hscs::HpkeKdfId.new(0x0001), hscs::HpkeAeadId.new(aead_id))
      ech_config = ech_config_with(cs)
      outer, = ECH.offer_ech(inner, ech_config, proc { |_| cs })
      ech = outer.extensions[Message::ExtensionType::ENCRYPTED_CLIENT_HELLO]
      aad = outer.serialize[4..]
                 .sub(ech.payload, "\x00" * ech.payload.length)

      receiver = OpenSSL::HPKE::Context::Receiver.new(
        OpenSSL::HPKE::Suite.new(0x0020, 0x0001, aead_id)
      )
      receiver.decap(ech.enc, key, "tls ech\x00" + ech_config.encode)
      receiver.open(aad, ech.payload)
    end

    it 'should be opened, if AEAD is AES-128-GCM' do
      expect { offer_and_open(0x0001) }.not_to raise_error
    end

    it 'should be opened, if AEAD is AES-256-GCM' do
      expect { offer_and_open(0x0002) }.not_to raise_error
    end

    it 'should be opened, if AEAD is ChaCha20Poly1305' do
      expect { offer_and_open(0x0003) }.not_to raise_error
    end
  end

  let(:key_config) do
    hkc = ECHConfig::ECHConfigContents::HpkeKeyConfig
    hkc.new(
      0,
      hkc::HpkeKemId.new(0x0020),
      hkc::HpkePublicKey.new("\x00" * 32),
      [
        hkc::HpkeSymmetricCipherSuite.new(
          hkc::HpkeSymmetricCipherSuite::HpkeKdfId.new(0x0001),
          hkc::HpkeSymmetricCipherSuite::HpkeAeadId.new(0x0001)
        )
      ]
    )
  end

  # an extension type whose high order bit is set is mandatory
  let(:unsupported_mandatory) do
    ECHConfig::ECHConfigContents::Extensions::UnknownExtension.new(0x8001)
  end

  let(:unsupported_optional) do
    ECHConfig::ECHConfigContents::Extensions::UnknownExtension.new(0x0001)
  end

  def echconfig(version, *extensions)
    ECHConfig.new(
      version,
      ECHConfig::ECHConfigContents.new(
        key_config,
        0,
        'localhost',
        ECHConfig::ECHConfigContents::Extensions.new(extensions.compact)
      )
    )
  end

  context 'ECHConfig' do
    it 'should be usable' do
      expect(ECH.usable?(echconfig("\xfe\x0d"))).to be true
    end

    it 'should NOT be usable, if it is nil' do
      expect(ECH.usable?(nil)).to be false
    end

    it 'should NOT be usable, whose version is unsupported' do
      expect(ECH.usable?(echconfig("\xfe\x0c"))).to be false
    end

    it 'should NOT be usable, which has an unsupported mandatory extension' do
      expect(ECH.usable?(echconfig("\xfe\x0d", unsupported_mandatory)))
        .to be false
    end

    it 'should be usable, which has an unsupported optional extension' do
      expect(ECH.usable?(echconfig("\xfe\x0d", unsupported_optional)))
        .to be true
    end
  end
end
