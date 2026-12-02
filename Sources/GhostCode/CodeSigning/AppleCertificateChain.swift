import Foundation

/// Built-in Apple intermediate CA certificates used to auto-complete CMS signing chains
/// when the caller only passes a leaf signing certificate.
public enum AppleCertificateChain {
    /// Apple Worldwide Developer Relations Certification Authority (G3), SHA-256:
    /// `dcf21878c77f4198e4b4614f03d696d89c66c66008d4244e1b99161aac91601f`.
    public static let wwdrG3Base64 = """
        MIIEUTCCAzmgAwIBAgIQfK9pCiW3Of57m0R6wXjF7jANBgkqhkiG9w0BAQsFADBiMQswCQYDVQQG
        EwJVUzETMBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBB
        dXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMjAwMjE5MTgxMzQ3WhcNMzAwMjIw
        MDAwMDAwWjB1MUQwQgYDVQQDDDtBcHBsZSBXb3JsZHdpZGUgRGV2ZWxvcGVyIFJlbGF0aW9ucyBD
        ZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTELMAkGA1UECwwCRzMxEzARBgNVBAoMCkFwcGxlIEluYy4x
        CzAJBgNVBAYTAlVTMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2PWJ/KhZC4fHTJEu
        LVaQ03gdpDDppUjvC0O/LYT7JF1FG+XrWTYSXFRknmxiLbTGl8rMPPbWBpH85QKmHGq0edVny6zp
        PwcR4YS8Rx1mjjmi6LRJ7TrS4RBgeo6TjMrA2gzAg9Dj+ZHWp4zIwXPirkbRYp2SqJBgN31ols2N
        4Pyb+ni743uvLRfdW/6AWSN1F7gSwe0b5TTO/iK1nkmw5VW/j4SiPKi6xYaVFuQAyZ8D0MyzOhZ7
        1gVcnetHrg21LYwOaU1A0EtMOwSejSGxrC5DVDDOwYqGlJhL32oNP/77HK6XF8J4CjDgXx9UO0m3
        JQAaN4LSVpelUkl8YDib7wIDAQABo4HvMIHsMBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0jBBgw
        FoAUK9BpR5R2Cf70a40uQKb3R01/CF4wRAYIKwYBBQUHAQEEODA2MDQGCCsGAQUFBzABhihodHRw
        Oi8vb2NzcC5hcHBsZS5jb20vb2NzcDAzLWFwcGxlcm9vdGNhMC4GA1UdHwQnMCUwI6AhoB+GHWh0
        dHA6Ly9jcmwuYXBwbGUuY29tL3Jvb3QuY3JsMB0GA1UdDgQWBBQJ/sAVkPmvZAqSErkmKGMMl+yn
        sjAOBgNVHQ8BAf8EBAMCAQYwEAYKKoZIhvdjZAYCAQQCBQAwDQYJKoZIhvcNAQELBQADggEBAK1l
        E+j24IF3RAJHQr5fpTkg6mKp/cWQyXMT1Z6b0KoPjY3L7QHPbChAW8dVJEH4/M/BtSPp3Ozxb8qA
        HXfCxGFJJWevD8o5Ja3T43rMMygNDi6hV0Bz+uZcrgZRKe3jhQxPYdwyFot30ETKXXIDMUacrptA
        Gvr04NM++i+MZp+XxFRZ79JI9AeZSWBZGcfdlNHAwWx/eCHvDOs7bJmCS1JgOLU5gm3sUjFTvg+R
        TElJdI+mUcuER04ddSduvfnSXPN/wmwLCTbiZOTCNwMUGdXqapSqqdv+9poIZ4vvK7iqF0mDr8/L
        vOnP6pVxsLRFoszlh6oKw0E6eVzaUDSdlTs=
        """

    public static let wwdrG3DER: Data? = Data(base64Encoded: wwdrG3Base64, options: .ignoreUnknownCharacters)

    private static let wwdrG3SubjectDER: Data? = wwdrG3DER.flatMap { try? X509Certificate(der: $0).subjectDER }

    /// Appends Apple WWDR G3 to `explicitChain` if `leaf` was issued by WWDR G3 and the
    /// intermediate certificate is not already present in the chain.
    public static func resolvedChain(for leaf: X509Certificate, explicitChain: [Data]) -> [Data] {
        guard let wwdrDER = wwdrG3DER,
              let wwdrSubject = wwdrG3SubjectDER,
              leaf.issuerDER == wwdrSubject else {
            return explicitChain
        }

        let alreadyIncluded = explicitChain.contains { certDER in
            (try? X509Certificate(der: certDER).subjectDER) == wwdrSubject
        }
        if alreadyIncluded {
            return explicitChain
        }
        return explicitChain + [wwdrDER]
    }
}
