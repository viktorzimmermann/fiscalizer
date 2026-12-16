class Fiscalizer
  module Serializers
    class Signature
      # FINA rejects RSA-SHA1 signatures in production from 1.1.2027
      # (Tehnicka specifikacija v2.7, NN 97/26); RSA-SHA256 is accepted since 1.5.2026.
      SIGNATURE_METHOD = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
      DIGEST_METHOD = 'http://www.w3.org/2001/04/xmlenc#sha256'

      def initialize(xml, reference, public_key, cert_issuer)
        @xml = xml
        @reference = reference
        @public_key = public_key
        @cert_issuer = cert_issuer
      end

      attr_reader :xml, :reference, :public_key, :cert_issuer

      def call
        xml.Signature('xmlns' => 'http://www.w3.org/2000/09/xmldsig#') do
          add_signed_info
          add_signature_value
          add_key_info
        end
      end

      private

      def add_signed_info
        xml.SignedInfo do
          xml.CanonicalizationMethod('Algorithm' => 'http://www.w3.org/2001/10/xml-exc-c14n#')
          xml.SignatureMethod('Algorithm' => SIGNATURE_METHOD)
          xml.Reference('URI' => reference) do
            xml.Transforms do
              xml.Transform('Algorithm' => 'http://www.w3.org/2000/09/xmldsig#enveloped-signature')
              xml.Transform('Algorithm' => 'http://www.w3.org/2001/10/xml-exc-c14n#')
            end
            xml.DigestMethod('Algorithm' => DIGEST_METHOD)
            xml.DigestValue
          end
        end
      end

      def add_signature_value
        xml.SignatureValue
      end

      def add_key_info
        xml.KeyInfo do
          xml.X509Data do
            xml.X509Certificate public_key_string
            xml.X509IssuerSerial do
              xml.X509IssuerName cert_issuer
              xml.X509SerialNumber '1053520622'
            end
          end
        end
      end

      def public_key_string
        public_key.to_s
          .gsub('-----BEGIN CERTIFICATE-----', '')
          .gsub('-----END CERTIFICATE-----', '')
          .gsub("\n", '')
      end
    end
  end
end
