import Foundation

public struct X509Certificate: Sendable, Equatable {
    public let der: Data
    public let issuerDER: Data
    public let serialDER: Data
    public let subjectDER: Data
    public let subjectCommonName: String?
    public let publicKeyAlgorithmOID: String?

    public enum Error: Swift.Error, Equatable {
        case notACertificate
        case missingField(String)
    }

    public init(der: Data) throws {
        self.der = der

        let root = try DERTLV.parseSingle(der).requiring(tag: DER.tagSequence)
        guard let tbsCertificate = root.children.first else {
            throw Error.notACertificate
        }

        let fields = tbsCertificate.children

        let offset = fields.first?.tag == 0xA0 ? 1 : 0
        guard fields.count > offset + 6 else {
            throw Error.missingField("tbsCertificate has \(fields.count) fields, need \(offset + 7)")
        }

        self.serialDER = fields[offset].encoded
        self.issuerDER = fields[offset + 2].encoded
        self.subjectDER = fields[offset + 4].encoded
        self.publicKeyAlgorithmOID = fields[offset + 5].children.first?.objectIdentifierValue
            .flatMap { DER.objectIdentifierValue(Data($0)) }
        self.subjectCommonName = Self.commonName(in: fields[offset + 4])
    }

    
    public var signatureAlgorithmOID: String {
        usesRSA
            ? GhostCodeConstants.OIDs.rsaEncryption
            : GhostCodeConstants.OIDs.ecdsaWithSHA256
    }

    public var usesRSA: Bool {
        publicKeyAlgorithmOID == GhostCodeConstants.OIDs.rsaEncryption
    }

    
    private static func commonName(in subject: DERTLV) -> String? {
        let commonNameArc: [UInt8] = [0x55, 0x04, 0x03]
        var found: String?
        for relativeDistinguishedName in subject.children {
            for attributeTypeAndValue in relativeDistinguishedName.children {
                let attributes = attributeTypeAndValue.children
                guard attributes.count >= 2,
                      Array(attributes[0].content) == commonNameArc else {
                    continue
                }
                found = String(decoding: attributes[1].content, as: UTF8.self)
            }
        }
        return found
    }
}
