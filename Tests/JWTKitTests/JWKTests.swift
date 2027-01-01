import JWTKit
import Testing

#if !canImport(Darwin)
import FoundationEssentials
#else
import Foundation
#endif

@Suite("JWK and JWKS Tests")
struct JWKTests {
    private static let akpKeyJSON = """
        {
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "kid": "pqc-mldsa-1",
            "use": "sig",
            "pub": "dGVzdC1wdWJsaWMta2V5"
        }
        """

    private static let octKeyJSON = """
        {
            "kty": "oct",
            "alg": "HS256",
            "kid": "sym-1",
            "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
        }
        """

    private static let rsaKey1JSON = """
        {
            "kty": "RSA",
            "alg": "RS256",
            "kid": "rsa-1",
            "n": "AQAB",
            "e": "AQAB"
        }
        """

    private static let rsaKey2JSON = """
        {
            "kty": "RSA",
            "alg": "RS512",
            "kid": "rsa-2",
            "n": "AQAB",
            "e": "AQAB"
        }
        """

    @Test("JWKS ignores unknown kty in start, middle, and end positions")
    func ignoresUnknownKeyTypesInMixedJWKS() throws {
        let cases: [(label: String, json: String, expectedKids: [String])] = [
            (
                "start",
                """
                {"keys": [\(Self.akpKeyJSON), \(Self.rsaKey1JSON)]}
                """,
                ["rsa-1"]
            ),
            (
                "middle",
                """
                {"keys": [\(Self.rsaKey1JSON), \(Self.akpKeyJSON), \(Self.rsaKey2JSON)]}
                """,
                ["rsa-1", "rsa-2"]
            ),
            (
                "end",
                """
                {"keys": [\(Self.rsaKey1JSON), \(Self.akpKeyJSON)]}
                """,
                ["rsa-1"]
            ),
            (
                "multiple unknown interleaved",
                """
                {"keys": [\(Self.akpKeyJSON), \(Self.rsaKey1JSON), \(Self.octKeyJSON), \(Self.rsaKey2JSON), \(Self.akpKeyJSON)]}
                """,
                ["rsa-1", "rsa-2"]
            ),
        ]

        let decoder = JSONDecoder()
        for testCase in cases {
            let jwks = try decoder.decode(JWKS.self, from: Data(testCase.json.utf8))
            let kids = jwks.keys.compactMap(\.keyIdentifier?.string)
            #expect(kids == testCase.expectedKids, "Position '\(testCase.label)' failed")
            #expect(jwks.keys.allSatisfy { $0.keyType == .rsa })
        }
    }

    @Test("JWT signed with classical key verifies via JWTKeyCollection.add(jwksJSON:) when JWKS also contains unknown kty")
    func verifiesJWTFromMixedJWKSWithUnknownKeyType() async throws {
        struct Payload: JWTPayload, Equatable {
            var sub: String
            func verify(using _: some JWTAlgorithm) throws {}
        }

        let x = "0tu_H2ShuV8RIgoOxFneTdxmQQYsSk5LdCPuEIBXT-hHd0ufc_OwjEbqilsYnTdm"
        let y = "RWRZz-tP83N0CGwroGyFVgH3PYAO6Oewpu4Xf6EXCp4-sU8uWegwjd72sBK6axj7"
        let privateKey = "k-1LAHQRSSMcyaouYK0YOzRbUKj6ISnvihO2XdLQZHQgMt9BkuCT0-539FSHmJxg"

        let signingCollection = try await JWTKeyCollection()
            .add(ecdsa: ES384PrivateKey(key: privateKey), kid: "ec-1")
        let token = try await signingCollection.sign(Payload(sub: "vapor"), kid: "ec-1")

        let mixedJWKS = """
            {
                "keys": [
                    \(Self.akpKeyJSON),
                    {
                        "kty": "EC",
                        "alg": "ES384",
                        "use": "sig",
                        "kid": "ec-1",
                        "x": "\(x)",
                        "y": "\(y)"
                    },
                    \(Self.octKeyJSON)
                ]
            }
            """

        let verifyingCollection = try await JWTKeyCollection().add(jwksJSON: mixedJWKS)
        let verified = try await verifyingCollection.verify(token, as: Payload.self)
        #expect(verified == Payload(sub: "vapor"))
    }

    @Test("JWKS containing only unknown kty values decodes to empty set")
    func decodesJWKSWithOnlyUnknownKeyTypesAsEmpty() async throws {
        let json = """
            {
                "keys": [
                    \(Self.akpKeyJSON),
                    \(Self.octKeyJSON),
                    {"kty": "FUTURE", "kid": "future-1"}
                ]
            }
            """

        let jwks = try JSONDecoder().decode(JWKS.self, from: Data(json.utf8))
        #expect(jwks == JWKS(keys: []))
        #expect(jwks.keys.isEmpty)

        await #expect(throws: Never.self) {
            try await JWTKeyCollection().add(jwksJSON: json)
        }
    }

    @Test(
        "Invalid JWKS structures and malformed known-kty entries still throw DecodingError",
        arguments: [
            "{}",
            #"{"keys": {}}"#,
            #"{"keys": "not-an-array"}"#,
            #"{"keys": null}"#,
            #"{"keys": [123]}"#,
            #"{"keys": ["not-an-object"]}"#,
            #"{"keys": [null]}"#,
            #"{"keys": [{"kid": "missing-kty"}]}"#,
            #"{"keys": [{"kty": 42, "kid": "non-string-kty"}]}"#,
            #"{"keys": [{"kty": "RSA", "n": 123, "e": "AQAB"}]}"#,
            #"{"keys": [{"kty": "RSA", "alg": "UNKNOWN", "n": "AQAB", "e": "AQAB"}]}"#,
        ]
    )
    func rejectsInvalidJWKSStructure(_ json: String) {
        #expect(throws: DecodingError.self) {
            _ = try JSONDecoder().decode(JWKS.self, from: Data(json.utf8))
        }
    }

    @Test("JWKS encode/decode round-trip is preserved")
    func roundTripsJWKS() throws {
        let original = JWKS(keys: [
            .rsa(.rs256, identifier: "rsa-1", modulus: "AQAB", exponent: "AQAB"),
            .ecdsa(.es256, identifier: "ec-1", x: "x-val", y: "y-val", curve: .p256),
            .octetKeyPair(.eddsa, identifier: "okp-1", x: "x-val", y: nil, curve: .ed25519),
        ])

        let encoded = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(JWKS.self, from: encoded)

        #expect(decoded == original)
        #expect(decoded.keys.count == 3)
    }
}
