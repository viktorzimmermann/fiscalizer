require 'spec_helper'
require 'active_support/core_ext/object/blank' # serializers/invoice.rb uses #blank?

# Tehnicka specifikacija za korisnike v2.7: from 1.1.2027 FINA rejects requests
# signed with RSA-SHA1 (error s004); the ZKI is MD5 of an RSA-SHA256 signature for
# receipts issued from 2027, of an RSA-SHA1 one before.
describe 'RSA-SHA256 signing' do
  let(:key) { OpenSSL::PKey::RSA.new(2048) }
  let(:certificate) do
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse('/C=HR/O=Test/CN=Fiscalizer')
    cert.public_key = key.public_key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    cert.sign(key, OpenSSL::Digest::SHA256.new)
    cert
  end

  let(:time_issued) { Time.new(2027, 1, 2, 10, 15, 30) }

  let(:invoice) do
    Fiscalizer::Invoice.new(
      uuid: SecureRandom.uuid, time_sent: Time.now, pin: '12345678901', in_vat_system: true,
      time_issued: time_issued, consistance_mark: 'P', issued_number: '1',
      issued_office: 'Pm2', issued_machine: '3', summed_total: 250.0, payment_method: 'K',
      operator_pin: '12345678900', subsequent_delivery: false
    ).tap { |i| i.tax_vat << Fiscalizer::Tax.new(base: 200.0, rate: 25.0, name: 'PDV') }
  end

  let(:ns) { { 'ds' => 'http://www.w3.org/2000/09/xmldsig#' } }

  before { Fiscalizer::SecurityCodeGenerator.new(invoice, key).call }

  it 'computes the ZKI of a receipt issued from 2027 as MD5 of an RSA-SHA256 signature' do
    unsigned = '12345678901' + '02.01.2027 10:15:30' + '1' + 'Pm2' + '3' + '250.00'
    expect(invoice.security_code).to eq(Digest::MD5.hexdigest(key.sign(OpenSSL::Digest::SHA256.new, unsigned)))
  end

  context 'issued in 2026, even when sent later' do
    let(:time_issued) { Time.new(2026, 12, 31, 23, 59, 59) }

    it 'keeps RSA-SHA1 for the ZKI' do
      unsigned = '12345678901' + '31.12.2026 23:59:59' + '1' + 'Pm2' + '3' + '250.00'
      expect(invoice.security_code).to eq(Digest::MD5.hexdigest(key.sign(OpenSSL::Digest::SHA1.new, unsigned)))
    end
  end

  it 'signs the request with RSA-SHA256 and a SHA-256 digest' do
    xml = Fiscalizer::Serializers::Invoice.new(invoice, key, certificate, true).call
    doc = Nokogiri::XML(xml)

    expect(doc.at_xpath('//ds:SignatureMethod', ns)['Algorithm']).to eq('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256')
    expect(doc.at_xpath('//ds:DigestMethod', ns)['Algorithm']).to eq('http://www.w3.org/2001/04/xmlenc#sha256')
    expect(doc.at_xpath('//ds:DigestValue', ns).text.unpack1('m').bytesize).to eq(32)
    expect(Xmldsig_fiscalizer::SignedDocument.new(xml).validate(certificate)).to be(true)
  end
end
