/// A JSON Web Key Set.
///
/// A JSON object that represents a set of JWKs.
/// Read specification (RFC 7517) https://tools.ietf.org/html/rfc7517.
public struct JWKS: Codable, Equatable, Sendable {
    /// All JSON Web Keys
    public var keys: [JWK]

    public init(keys: [JWK]) {
        self.keys = keys
    }

    private enum CodingKeys: String, CodingKey {
        case keys
    }

    private struct DecodedJWK: Decodable {
        private enum CodingKeys: String, CodingKey {
            case keyType = "kty"
        }

        let jwk: JWK?

        init(from decoder: any Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            let keyType = try container.decode(String.self, forKey: .keyType)
            guard JWK.KeyType(rawValue: keyType) != nil else {
                self.jwk = nil
                return
            }
            self.jwk = try JWK(from: decoder)
        }
    }

    /// Decodes a JWK Set, ignoring entries whose `kty` value is not recognized
    /// in accordance with RFC 7517 Section 5.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        var keysContainer = try container.nestedUnkeyedContainer(forKey: .keys)
        var keys: [JWK] = []
        if let count = keysContainer.count {
            keys.reserveCapacity(count)
        }
        while !keysContainer.isAtEnd {
            if let jwk = try keysContainer.decode(DecodedJWK.self).jwk {
                keys.append(jwk)
            }
        }
        self.keys = keys
    }

    /// Two sets are equal if they hold the same keys, in any order and ignoring duplicates.
    /// RFC 7517 section 5.1: by default, the order of the keys does not imply a preference.
    public static func == (lhs: JWKS, rhs: JWKS) -> Bool {
        Set(lhs.keys) == Set(rhs.keys)
    }

    /// Retrieves the desired key from the JSON Web Key Set
    /// - Parameters:
    ///   - identifier: The `kid` value to lookup.
    ///   - type: The `kty` value.
    public func find(identifier: String, type: JWK.KeyType) -> JWK? {
        self.keys.first(where: { $0.keyType == type && $0.keyIdentifier?.string == identifier })
    }

    /// Retrieves the desired key from the JSON Web Key Set
    /// - Parameters:
    ///   - identifier: The `kid` value to lookup.
    ///   - type: The `kty` value.
    public func find(identifier: JWKIdentifier, type: JWK.KeyType) -> JWK? {
        self.find(identifier: identifier.string, type: type)
    }

    /// Retrieves the desired keys from the JSON Web Key Set
    /// Multiple keys can have the same `kid` if they have different `kty` values.
    /// - Parameter identifier: The `kid` value to lookup.
    public func find(identifier: JWKIdentifier) -> [JWK]? {
        self.find(identifier: identifier.string)
    }

    /// Retrieves the desired keys from the JSON Web Key Set
    /// Multiple keys can have the same `kid` if they have different `kty` values.
    /// - Parameter identifier: The `kid` value to lookup.
    public func find(identifier: String) -> [JWK]? {
        self.keys.filter { $0.keyIdentifier?.string == identifier }
    }
}
