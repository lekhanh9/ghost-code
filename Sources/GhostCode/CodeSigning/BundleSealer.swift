import Foundation

public enum BundleSealerError: Error, LocalizedError, Equatable {
    case enumerationFailed(String)
    case unreadableFile(String)
    case serializationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .enumerationFailed(let path):
            return "Failed to enumerate bundle at \(path)"
        case .unreadableFile(let path):
            return "Failed to read file at \(path)"
        case .serializationFailed(let reason):
            return "Failed to serialize CodeResources plist: \(reason)"
        }
    }
}

public final class BundleSealer: Sendable {

    /// Default code signing resource rules for v1 (files) matching Apple codesign specification.
    public static let defaultRules: [String: any Sendable] = [
        "^.*": true,
        "^.*\\.lproj/": [
            "optional": true,
            "weight": 1000.0
        ],
        "^.*\\.lproj/locversion.plist$": [
            "omit": true,
            "weight": 1100.0
        ],
        "^Base\\.lproj/": [
            "weight": 1010.0
        ],
        "^version.plist$": true
    ]

    /// Default code signing resource rules for v2 (files2) matching Apple codesign specification.
    public static let defaultRules2: [String: any Sendable] = [
        ".*\\.dSYM($|/)": [
            "weight": 11.0
        ],
        "^(.*/)?\\.DS_Store$": [
            "omit": true,
            "weight": 2000.0
        ],
        "^.*": true,
        "^.*\\.lproj/": [
            "optional": true,
            "weight": 1000.0
        ],
        "^.*\\.lproj/locversion.plist$": [
            "omit": true,
            "weight": 1100.0
        ],
        "^Base\\.lproj/": [
            "weight": 1010.0
        ],
        "^Info\\.plist$": [
            "omit": true,
            "weight": 20.0
        ],
        "^PkgInfo$": [
            "omit": true,
            "weight": 20.0
        ],
        "^embedded\\.provisionprofile$": [
            "weight": 20.0
        ],
        "^version\\.plist$": [
            "weight": 20.0
        ]
    ]

    /// Code signing resource rules for v2 including Apple's standard `nested` directory/binary rules.
    public static let defaultNestedRules2: [String: any Sendable] = {
        var nested = defaultRules2
        nested["^[^/]+$"] = [
            "nested": true,
            "weight": 10.0
        ]
        nested["^(Frameworks|SharedFrameworks|PlugIns|Plug-ins|XPCServices|Helpers|MacOS|Library/(Automator|Spotlight|LoginItems))/"] = [
            "nested": true,
            "weight": 10.0
        ]
        return nested
    }()

    public let bundleURL: URL
    public let executableName: String?
    public let rules: [String: any Sendable]
    public let rules2: [String: any Sendable]
    public let sealNestedBundles: Bool

    public init(
        bundleURL: URL,
        executableName: String? = nil,
        rules: [String: any Sendable] = BundleSealer.defaultRules,
        rules2: [String: any Sendable] = BundleSealer.defaultRules2,
        sealNestedBundles: Bool = false
    ) {
        self.bundleURL = bundleURL
        self.executableName = executableName
        self.rules = rules
        if sealNestedBundles && !rules2.values.contains(where: { ($0 as? [String: Any])?["nested"] as? Bool == true }) {
            var merged = rules2
            merged["^[^/]+$"] = [
                "nested": true,
                "weight": 10.0
            ]
            merged["^(Frameworks|SharedFrameworks|PlugIns|Plug-ins|XPCServices|Helpers|MacOS|Library/(Automator|Spotlight|LoginItems))/"] = [
                "nested": true,
                "weight": 10.0
            ]
            self.rules2 = merged
        } else {
            self.rules2 = rules2
        }
        self.sealNestedBundles = sealNestedBundles
    }

    /// Generates _CodeSignature/CodeResources XML plist data for the given app bundle.
    /// Also writes the plist to `[appURL]/_CodeSignature/CodeResources` when `writeToBundle` is true.
    @discardableResult
    public static func generateCodeResources(
        for appURL: URL,
        executableName: String? = nil,
        writeToBundle: Bool = true,
        rules: [String: any Sendable] = BundleSealer.defaultRules,
        rules2: [String: any Sendable] = BundleSealer.defaultRules2,
        sealNestedBundles: Bool = false
    ) throws -> Data {
        let sealer = BundleSealer(
            bundleURL: appURL,
            executableName: executableName,
            rules: rules,
            rules2: rules2,
            sealNestedBundles: sealNestedBundles
        )
        let data = try sealer.buildData()
        if writeToBundle {
            try writeCodeResources(data, to: appURL)
        }
        return data
    }

    /// Seals the bundle by generating CodeResources and writing it to `[appURL]/_CodeSignature/CodeResources`.
    @discardableResult
    public static func seal(
        appURL: URL,
        executableName: String? = nil,
        rules: [String: any Sendable] = BundleSealer.defaultRules,
        rules2: [String: any Sendable] = BundleSealer.defaultRules2,
        sealNestedBundles: Bool = false
    ) throws -> Data {
        return try generateCodeResources(
            for: appURL,
            executableName: executableName,
            writeToBundle: true,
            rules: rules,
            rules2: rules2,
            sealNestedBundles: sealNestedBundles
        )
    }

    /// Instance method to build the XML plist data.
    public func build() throws -> Data {
        return try buildData()
    }

    /// Instance method to seal the bundle and write CodeResources to disk.
    @discardableResult
    public func seal() throws -> Data {
        let data = try buildData()
        try Self.writeCodeResources(data, to: bundleURL)
        return data
    }

    private static func writeCodeResources(_ data: Data, to appURL: URL) throws {
        let sigDir = appURL.appendingPathComponent("_CodeSignature")
        try FileManager.default.createDirectory(at: sigDir, withIntermediateDirectories: true)
        let codeResourcesURL = sigDir.appendingPathComponent("CodeResources")
        try data.write(to: codeResourcesURL, options: .atomic)
    }

    private func buildData() throws -> Data {
        let fileManager = FileManager.default
        let canonicalBundleURL = bundleURL.resolvingSymlinksInPath()

        // Determine executable name from Info.plist if not explicitly provided
        var execName = executableName
        if execName == nil {
            let infoURL = canonicalBundleURL.appendingPathComponent("Info.plist")
            if let data = try? Data(contentsOf: infoURL),
               let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
               let name = plist["CFBundleExecutable"] as? String {
                execName = name
            }
        }

        var isBundleDir: ObjCBool = false
        guard fileManager.fileExists(atPath: canonicalBundleURL.path, isDirectory: &isBundleDir), isBundleDir.boolValue else {
            throw BundleSealerError.enumerationFailed(bundleURL.path)
        }

        guard let enumerator = fileManager.enumerator(atPath: canonicalBundleURL.path) else {
            throw BundleSealerError.enumerationFailed(bundleURL.path)
        }

        struct CandidateFile {
            let relativePath: String
            let url: URL
        }

        let compiledRules = rules.compactMap { CompiledRule(pattern: $0.key, config: $0.value) }
        let compiledRules2 = rules2.compactMap { CompiledRule(pattern: $0.key, config: $0.value) }

        var candidateFiles: [CandidateFile] = []
        var nestedBundles: [(relativePath: String, info: NestedCodeSignatureInfo, optional: Bool)] = []

        while let rawRelativePath = enumerator.nextObject() as? String {
            var relativePath = rawRelativePath
            while relativePath.hasPrefix("/") {
                relativePath.removeFirst()
            }
            guard !relativePath.isEmpty else { continue }

            // Ignore the current bundle's own _CodeSignature directory and its contents
            if relativePath == "_CodeSignature" || relativePath.hasPrefix("_CodeSignature/") {
                enumerator.skipDescendants()
                continue
            }

            let fileURL = canonicalBundleURL.appendingPathComponent(relativePath)

            var isDir: ObjCBool = false
            let exists = fileManager.fileExists(atPath: fileURL.path, isDirectory: &isDir)

            if exists && isDir.boolValue {
                if sealNestedBundles {
                    let eval2 = Self.evaluate(path: relativePath, against: compiledRules2)
                    let dirName = fileURL.lastPathComponent
                    if eval2.nested,
                       dirName.contains("."),
                       let nestedExec = Self.resolveNestedBundleExecutable(at: fileURL),
                       let sigInfo = Self.inspectNestedMachO(at: nestedExec) {
                        nestedBundles.append((relativePath: relativePath, info: sigInfo, optional: eval2.optional))
                        enumerator.skipDescendants()
                    }
                }
                continue
            }

            // Exclude main executable binary
            if let execName = execName, relativePath == execName {
                continue
            }

            if sealNestedBundles {
                let eval2 = Self.evaluate(path: relativePath, against: compiledRules2)
                if eval2.nested,
                   Self.isMachOFile(at: fileURL),
                   let sigInfo = Self.inspectNestedMachO(at: fileURL) {
                    nestedBundles.append((relativePath: relativePath, info: sigInfo, optional: eval2.optional))
                    continue
                }
            }

            candidateFiles.append(CandidateFile(relativePath: relativePath, url: fileURL))
        }

        // Sort files deterministically
        candidateFiles.sort { $0.relativePath < $1.relativePath }
        nestedBundles.sort { $0.relativePath < $1.relativePath }

        var files: [String: Any] = [:]
        var files2: [String: [String: Any]] = [:]

        for nested in nestedBundles {
            var entry: [String: Any] = [
                "cdhash": nested.info.cdHash,
                "requirement": nested.info.requirement
            ]
            if nested.optional {
                entry["optional"] = true
            }
            files2[nested.relativePath] = entry
        }

        struct EvaluatedCandidate {
            let relativePath: String
            let url: URL
            let eval1: RuleEvaluation
            let eval2: RuleEvaluation
        }

        var evaluatedCandidates: [EvaluatedCandidate] = []
        evaluatedCandidates.reserveCapacity(candidateFiles.count)
        for candidate in candidateFiles {
            let eval1 = Self.evaluate(path: candidate.relativePath, against: compiledRules)
            let eval2 = Self.evaluate(path: candidate.relativePath, against: compiledRules2)
            if eval1.omit && eval2.omit {
                continue
            }
            evaluatedCandidates.append(EvaluatedCandidate(
                relativePath: candidate.relativePath,
                url: candidate.url,
                eval1: eval1,
                eval2: eval2
            ))
        }

        struct HashedCandidate {
            let candidate: EvaluatedCandidate
            let sha1: Data?
            let sha256: Data?
        }

        final class HashStorage: @unchecked Sendable {
            let lock = NSLock()
            var results: [HashedCandidate?]
            var firstError: Error?

            init(count: Int) {
                self.results = [HashedCandidate?](repeating: nil, count: count)
            }
        }

        let storage = HashStorage(count: evaluatedCandidates.count)

        let hashWork: @Sendable (Int) -> Void = { index in
            let failed = storage.lock.withLock { storage.firstError != nil }
            if failed { return }
            let item = evaluatedCandidates[index]
            do {
                let fileData = try Data(contentsOf: item.url, options: .mappedIfSafe)
                let sha1: Data? = item.eval1.omit ? nil : fileData.withUnsafeBytes { CryptoHelpers.sha1($0) }
                let sha256: Data? = item.eval2.omit ? nil : fileData.withUnsafeBytes { CryptoHelpers.sha256($0) }
                let hashed = HashedCandidate(candidate: item, sha1: sha1, sha256: sha256)
                storage.lock.withLock {
                    storage.results[index] = hashed
                }
            } catch {
                storage.lock.withLock {
                    if storage.firstError == nil {
                        storage.firstError = BundleSealerError.unreadableFile(item.url.path)
                    }
                }
            }
        }

        if evaluatedCandidates.count >= 16 {
            DispatchQueue.concurrentPerform(iterations: evaluatedCandidates.count, execute: hashWork)
        } else {
            for i in 0..<evaluatedCandidates.count {
                hashWork(i)
            }
        }

        if let error = storage.firstError {
            throw error
        }

        for result in storage.results {
            guard let result else { continue }
            let item = result.candidate
            if let sha1 = result.sha1 {
                if item.eval1.optional {
                    files[item.relativePath] = [
                        "hash": sha1,
                        "optional": true
                    ]
                } else {
                    files[item.relativePath] = sha1
                }
            }

            if let sha256 = result.sha256 {
                var entry: [String: Any] = [
                    "hash2": sha256
                ]
                if item.eval2.optional {
                    entry["optional"] = true
                }
                files2[item.relativePath] = entry
            }
        }

        let plistDict: [String: Any] = [
            "files": files,
            "files2": files2,
            "rules": rules,
            "rules2": rules2
        ]

        do {
            return try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
        } catch {
            throw BundleSealerError.serializationFailed(error.localizedDescription)
        }
    }

    private struct NestedCodeSignatureInfo {
        let cdHash: Data
        let requirement: String
    }

    private static func resolveNestedBundleExecutable(at bundleURL: URL) -> URL? {
        let fm = FileManager.default
        let searchRoot: URL
        let currentVersionURL = bundleURL.appendingPathComponent("Versions/Current")
        if fm.fileExists(atPath: currentVersionURL.path) {
            searchRoot = currentVersionURL.resolvingSymlinksInPath()
        } else {
            searchRoot = bundleURL
        }

        for plistURL in [
            searchRoot.appendingPathComponent("Info.plist"),
            searchRoot.appendingPathComponent("Resources/Info.plist")
        ] {
            if let data = try? Data(contentsOf: plistURL),
               let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
               let execName = plist["CFBundleExecutable"] as? String, !execName.isEmpty {
                let candidate = searchRoot.appendingPathComponent(execName)
                if fm.fileExists(atPath: candidate.path) {
                    return candidate
                }
                let macCandidate = searchRoot.appendingPathComponent("Contents/MacOS/\(execName)")
                if fm.fileExists(atPath: macCandidate.path) {
                    return macCandidate
                }
            }
        }

        let baseName = bundleURL.deletingPathExtension().lastPathComponent
        let fallback = searchRoot.appendingPathComponent(baseName)
        if fm.fileExists(atPath: fallback.path) {
            return fallback
        }
        return nil
    }

    private static func isMachOFile(at url: URL) -> Bool {
        guard let fh = try? FileHandle(forReadingFrom: url) else {
            return false
        }
        defer { fh.closeFile() }
        let header = fh.readData(ofLength: 4)
        guard header.count == 4 else {
            return false
        }
        let magicLE = header.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: 0, as: UInt32.self)) }
        let magicBE = header.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: 0, as: UInt32.self)) }
        return magicLE == GhostCodeConstants.MachO.MH_MAGIC_64
            || magicLE == GhostCodeConstants.MachO.MH_MAGIC
            || magicBE == GhostCodeConstants.MachO.FAT_MAGIC
            || magicBE == GhostCodeConstants.MachO.FAT_MAGIC_64
    }

    private static func inspectNestedMachO(at url: URL) -> NestedCodeSignatureInfo? {
        guard let fileData = try? Data(contentsOf: url, options: .mappedIfSafe), fileData.count >= 8 else { return nil }
        let beMagic = fileData.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: 0, as: UInt32.self)) }

        let thinData: Data
        if beMagic == GhostCodeConstants.MachO.FAT_MAGIC || beMagic == GhostCodeConstants.MachO.FAT_MAGIC_64 {
            let is64 = (beMagic == GhostCodeConstants.MachO.FAT_MAGIC_64)
            let nfat = fileData.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: 4, as: UInt32.self)) }
            let entrySize = is64 ? 32 : 20
            guard nfat > 0, nfat < 64, fileData.count >= 8 + Int(nfat) * entrySize else { return nil }
            var foundSlice: Data?
            for i in 0..<Int(nfat) {
                let off = 8 + i * entrySize
                let sliceOff: UInt64
                let sliceSize: UInt64
                if is64 {
                    sliceOff = fileData.withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(fromByteOffset: off + 8, as: UInt64.self)) }
                    sliceSize = fileData.withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(fromByteOffset: off + 16, as: UInt64.self)) }
                } else {
                    sliceOff = UInt64(fileData.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: off + 8, as: UInt32.self)) })
                    sliceSize = UInt64(fileData.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: off + 12, as: UInt32.self)) })
                }
                guard sliceOff + sliceSize <= UInt64(fileData.count), sliceSize >= 4 else { continue }
                let candidate = fileData.subdata(in: Int(sliceOff)..<Int(sliceOff + sliceSize))
                let sliceMagic = candidate.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: 0, as: UInt32.self)) }
                if sliceMagic == GhostCodeConstants.MachO.MH_MAGIC_64 {
                    foundSlice = candidate
                    break
                }
            }
            guard let slice = foundSlice else { return nil }
            thinData = slice
        } else {
            thinData = fileData
        }

        guard let reader = try? MachOReader(data: thinData),
              let sigCmd = reader.codeSignatureCommand else {
            return nil
        }

        let sbStart = Int(sigCmd.dataoff)
        let sbEnd = sbStart + Int(sigCmd.datasize)
        guard sbStart >= 0, sbEnd <= thinData.count, sbEnd - sbStart >= 12 else { return nil }
        let superBlob = thinData.subdata(in: sbStart..<sbEnd)

        let sbMagic = readBE32(superBlob, at: 0)
        let sbCount = readBE32(superBlob, at: 8)
        guard sbMagic == GhostCodeConstants.CodeSigning.CSMAGIC_EMBEDDED_SIGNATURE,
              superBlob.count >= 12 + Int(sbCount) * 8 else {
            return nil
        }

        var slot0CD: Data?
        var alternateCD: Data?
        var hasRequirements = false
        var leafCommonName: String?

        for i in 0..<Int(sbCount) {
            let entryOff = 12 + i * 8
            let slotType = readBE32(superBlob, at: entryOff)
            let blobOff = Int(readBE32(superBlob, at: entryOff + 4))
            guard blobOff >= 0, blobOff + 8 <= superBlob.count else { continue }
            let blobLen = Int(readBE32(superBlob, at: blobOff + 4))
            guard blobLen >= 8, blobOff + blobLen <= superBlob.count else { continue }
            let blob = superBlob.subdata(in: blobOff..<(blobOff + blobLen))

            if slotType == GhostCodeConstants.CodeSigning.CSSLOT_CODEDIRECTORY {
                slot0CD = blob
            } else if slotType == GhostCodeConstants.CodeSigning.CSSLOT_ALTERNATE_CODEDIRECTORIES {
                alternateCD = blob
            } else if slotType == GhostCodeConstants.CodeSigning.CSSLOT_REQUIREMENTS {
                hasRequirements = true
            } else if slotType == GhostCodeConstants.CodeSigning.CSSLOT_SIGNATURESLOT, blobLen > 8 {
                leafCommonName = extractCMSLeafCommonName(blob.subdata(in: 8..<blob.count))
            }
        }

        guard let preferredCD = alternateCD ?? slot0CD, preferredCD.count >= 44 else {
            return nil
        }

        let hashType = preferredCD[37]
        let cdHash: Data
        if hashType == GhostCodeConstants.CodeSigning.CS_HASHTYPE_SHA1 {
            cdHash = CryptoHelpers.sha1(preferredCD)
        } else {
            cdHash = Data(CryptoHelpers.sha256(preferredCD).prefix(20))
        }

        let identOffset = Int(readBE32(preferredCD, at: 20))
        let identifier: String
        if identOffset >= 44 && identOffset < preferredCD.count {
            let tail = preferredCD.subdata(in: identOffset..<preferredCD.count)
            identifier = String(decoding: tail.prefix(while: { $0 != 0 }), as: UTF8.self)
        } else {
            identifier = ""
        }

        let requirement: String
        if hasRequirements, !identifier.isEmpty, let cn = leafCommonName, !cn.isEmpty {
            let escIdent = identifier.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            let escCN = cn.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            requirement = "identifier \"\(escIdent)\" and anchor apple generic and certificate leaf[subject.CN] = \"\(escCN)\" and certificate 1[field.1.2.840.113635.100.6.2.1] /* exists */"
        } else {
            let cdHashHex = cdHash.map { String(format: "%02x", $0) }.joined()
            requirement = "cdhash H\"\(cdHashHex)\""
        }

        return NestedCodeSignatureInfo(cdHash: cdHash, requirement: requirement)
    }

    private static func extractCMSLeafCommonName(_ cmsData: Data) -> String? {
        guard let contentInfo = try? DERTLV.parseSingle(cmsData),
              contentInfo.children.count >= 2,
              let signedData = contentInfo.children[1].children.first else {
            return nil
        }
        // SignedData.certificates is tagged [0] IMPLICIT (0xA0)
        guard let certsNode = signedData.children.first(where: { $0.tag == 0xA0 }),
              let firstCert = certsNode.children.first,
              let x509 = try? X509Certificate(der: firstCert.encoded) else {
            return nil
        }
        return x509.subjectCommonName
    }

    private static func readBE32(_ data: Data, at offset: Int) -> UInt32 {
        data.withUnsafeBytes { raw in
            UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
        }
    }

    private struct CompiledRule {
        let pattern: String
        let regex: NSRegularExpression
        let weight: Double
        let omit: Bool
        let optional: Bool
        let nested: Bool

        init?(pattern: String, config: any Sendable) {
            guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
            self.pattern = pattern
            self.regex = regex

            if let dict = config as? [String: any Sendable] {
                self.weight = (dict["weight"] as? Double) ?? (dict["weight"] as? NSNumber)?.doubleValue ?? 1.0
                self.omit = (dict["omit"] as? Bool) ?? false
                self.optional = (dict["optional"] as? Bool) ?? false
                self.nested = (dict["nested"] as? Bool) ?? false
            } else if let boolVal = config as? Bool {
                self.weight = 1.0
                self.omit = !boolVal
                self.optional = false
                self.nested = false
            } else {
                self.weight = 1.0
                self.omit = false
                self.optional = false
                self.nested = false
            }
        }

        func matches(_ path: String) -> Bool {
            let range = NSRange(path.startIndex..<path.endIndex, in: path)
            return regex.firstMatch(in: path, options: [], range: range) != nil
        }
    }

    private struct RuleEvaluation {
        let omit: Bool
        let optional: Bool
        let nested: Bool
    }

    private static func evaluate(path: String, against rules: [CompiledRule]) -> RuleEvaluation {
        var bestWeight: Double = -Double.infinity
        var winningRule: CompiledRule?

        for rule in rules {
            if rule.matches(path) {
                if rule.weight > bestWeight {
                    bestWeight = rule.weight
                    winningRule = rule
                }
            }
        }

        guard let winner = winningRule else {
            return RuleEvaluation(omit: false, optional: false, nested: false)
        }
        return RuleEvaluation(omit: winner.omit, optional: winner.optional, nested: winner.nested)
    }
}
