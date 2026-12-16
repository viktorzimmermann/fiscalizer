class Fiscalizer
  class SecurityCodeGenerator
    def initialize(invoice, private_key)
      @invoice = invoice
      @private_key = private_key
    end

    attr_reader :invoice, :private_key

    def call
      invoice.security_code = md5_digest
    end

    private

    def md5_digest
      Digest::MD5.hexdigest(signed_code)
    end

    # The ZKI follows the rule in force on the receipt's issue date, so it can be
    # re-created later for any receipt: RSA-SHA1 for receipts issued up to
    # 31.12.2026 (Pravilnik cl. 16 st. 2 as worded until NN 97/2026), RSA-SHA256 from
    # 1.1.2027 (NN 97/2026 refers cl. 16 to Tehnicka specifikacija v2.7, chapter 12).
    # The year is read from the same wall-clock time that goes into the code.
    SHA256_FROM_YEAR = 2027

    def signed_code
      OpenSSL::PKey::RSA.new(private_key).sign(digest, unsigned_code)
    end

    def digest
      invoice.time_issued.year >= SHA256_FROM_YEAR ? OpenSSL::Digest::SHA256.new : OpenSSL::Digest::SHA1.new
    end

    def unsigned_code
      invoice.pin + invoice.time_issued_str(' ') + invoice.issued_number.to_s +
        invoice.issued_office.to_s + invoice.issued_machine.to_s + invoice.summed_total_str
    end
  end
end
