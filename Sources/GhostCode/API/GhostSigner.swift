import Foundation

public enum GhostSignerError: Swift.Error, Equatable {
    case missingCertificate
    case cmsWithoutContentSigner
}

public final class GhostSigner: @unchecked Sendable {
    /// Which CodeDirectory blobs to put in the signature.
    public enum CodeDirectoryMode: Sendable, Equatable {
        /// A single SHA-256 CodeDirectory in slot 0. What `codesign` emits for current iOS and what
        /// zsign made its default; iOS 11+ never reads anything else.
        case sha256Only
        /// SHA-1 in slot 0 plus the SHA-256 alternate in slot 0x1000, for iOS 10 and older verifiers.
        /// The CMS must then cover the SHA-1 blob and the cdhashes attributes must list both, or
        /// Apple rejects the signature with errSecCSSignatureFailed.
        case dualHash
    }

    public init() {}

    public static func sign(binaryURL: URL, entitlements: [String: Any]? = nil, outputURL: URL? = nil) throws {
        let signer = GhostSigner()
        try signer.sign(binaryURL: binaryURL, entitlements: entitlements, outputURL: outputURL)
    }

    public func sign(
        binaryURL: URL,
        identifier: String = "GhostCode",
        entitlements: [String: Any]? = nil,
        cert: SecCertificate? = nil,
        key: SecKey? = nil,
        rawCertificate: Data? = nil,
        rawPrivateKey: Data? = nil,
        teamID: String? = nil,
        subjectCommonName: String? = nil,
        certificateChain: [Data] = [],
        contentSigner: PKCS7ContentSigner? = nil,
        outputURL: URL? = nil,
        isAdHoc: Bool? = nil,
        codeDirectoryMode: CodeDirectoryMode = .sha256Only
    ) throws {
        var binaryData: Data
        do {
            binaryData = try Data(contentsOf: binaryURL, options: .mappedIfSafe)
        } catch {
            throw MachOWriterError.fileWriteError("Failed to read binary at \(binaryURL.path): \(error.localizedDescription)")
        }

        try sign(
            binaryData: &binaryData,
            identifier: identifier,
            entitlements: entitlements,
            cert: cert,
            key: key,
            rawCertificate: rawCertificate,
            rawPrivateKey: rawPrivateKey,
            teamID: teamID,
            subjectCommonName: subjectCommonName,
            certificateChain: certificateChain,
            contentSigner: contentSigner,
            isAdHoc: isAdHoc,
            codeDirectoryMode: codeDirectoryMode
        )

        let destinationURL = outputURL ?? binaryURL
        do {
            try binaryData.write(to: destinationURL, options: .atomic)
        } catch {
            throw MachOWriterError.fileWriteError("Failed to write signed binary to \(destinationURL.path): \(error.localizedDescription)")
        }
    }

    private struct ThinSigningContext {
        let identifier: String
        let effectiveIsAdHoc: Bool
        let leaf: X509Certificate?
        let leafCertificateDER: Data?
        let xmlEntitlementsBlob: Data?
        let derEntitlementsBlob: Data?
        let requirementsBlob: Data?
        let teamID: String?
        let certificateChain: [Data]
        let cmsSigner: PKCS7ContentSigner?
        let getTaskAllow: Bool
        let codeDirectoryMode: CodeDirectoryMode
    }

    private struct FatArchSlice {
        let cpuType: UInt32
        let cpuSubtype: UInt32
        let offset: UInt64
        let size: UInt64
        let align: UInt32
        let reserved: UInt32
    }

    public func sign(
        binaryData: inout Data,
        identifier: String = "GhostCode",
        entitlements: [String: Any]? = nil,
        cert: SecCertificate? = nil,
        key: SecKey? = nil,
        rawCertificate: Data? = nil,
        rawPrivateKey: Data? = nil,
        infoPlistData: Data? = nil,
        resourceDirData: Data? = nil,
        teamID: String? = nil,
        subjectCommonName: String? = nil,
        certificateChain: [Data] = [],
        contentSigner: PKCS7ContentSigner? = nil,
        isAdHoc: Bool? = nil,
        codeDirectoryMode: CodeDirectoryMode = .sha256Only
    ) throws {
        let leafCertificateDER = GhostSigner.resolvedCertificateDER(cert: cert, rawCertificate: rawCertificate)
        let hasSigningKey = key != nil || rawPrivateKey != nil || contentSigner != nil
        let effectiveIsAdHoc = isAdHoc ?? (leafCertificateDER == nil || !hasSigningKey)

        // Build the shared slot blobs & CMS signer once; each thin slice only differs by its Mach-O pages.
        var xmlEntitlementsBlob: Data? = nil
        var derEntitlementsBlob: Data? = nil

        if let entitlements, !entitlements.isEmpty {
            let xml = try PropertyListSerialization.data(fromPropertyList: entitlements, format: .xml, options: 0)
            xmlEntitlementsBlob = CodeSigningSlot.xmlEntitlements(xml)
            derEntitlementsBlob = CodeSigningSlot.derEntitlements(try DEREncoder.encode(entitlements: entitlements))
        }

        var leaf: X509Certificate?
        if let leafCertificateDER {
            leaf = try X509Certificate(der: leafCertificateDER)
        }
        let requirementsBlob = effectiveIsAdHoc ? nil : CodeSigningSlot.requirements(
            bundleID: identifier,
            subjectCommonName: subjectCommonName ?? leaf?.subjectCommonName
        )
        let cmsSigner = try resolveContentSigner(
            contentSigner: contentSigner,
            key: key,
            rawPrivateKey: rawPrivateKey,
            leaf: leaf,
            isAdHoc: effectiveIsAdHoc
        )
        let context = ThinSigningContext(
            identifier: identifier,
            effectiveIsAdHoc: effectiveIsAdHoc,
            leaf: leaf,
            leafCertificateDER: leafCertificateDER,
            xmlEntitlementsBlob: xmlEntitlementsBlob,
            derEntitlementsBlob: derEntitlementsBlob,
            requirementsBlob: requirementsBlob,
            teamID: teamID,
            certificateChain: certificateChain,
            cmsSigner: cmsSigner,
            getTaskAllow: entitlements?["get-task-allow"] as? Bool ?? false,
            codeDirectoryMode: codeDirectoryMode
        )

        if binaryData.count >= 4 {
            let bigEndianMagic = Self.readBE32(from: binaryData, at: 0)
            if bigEndianMagic == GhostCodeConstants.MachO.FAT_MAGIC
                || bigEndianMagic == GhostCodeConstants.MachO.FAT_MAGIC_64 {
                try signFatMachO(
                    binaryData: &binaryData,
                    magic: bigEndianMagic,
                    infoPlistData: infoPlistData,
                    resourceDirData: resourceDirData,
                    context: context
                )
                return
            }
        }

        try signThinMachO(
            binaryData: &binaryData,
            infoPlistData: infoPlistData,
            resourceDirData: resourceDirData,
            context: context
        )
    }

    /// Signs each 64-bit Mach-O slice inside a universal/fat (`0xCAFEBABE` / `0xCAFEBABF`) container
    /// and reassembles the container preserving per-slice CPU metadata and page alignment.
    private func signFatMachO(
        binaryData: inout Data,
        magic: UInt32,
        infoPlistData: Data?,
        resourceDirData: Data?,
        context: ThinSigningContext
    ) throws {
        guard binaryData.count >= 8 else {
            throw MachOReader.Error.fileTooSmall
        }
        let is64BitFat = (magic == GhostCodeConstants.MachO.FAT_MAGIC_64)
        let nfatArch = Self.readBE32(from: binaryData, at: 4)
        guard nfatArch > 0, nfatArch < 64 else {
            throw MachOReader.Error.malformedLoadCommand(offset: 4)
        }

        let entrySize = is64BitFat ? 32 : 20
        let headerTableEnd = 8 + Int(nfatArch) * entrySize
        guard binaryData.count >= headerTableEnd else {
            throw MachOReader.Error.fileTooSmall
        }

        var slices: [FatArchSlice] = []
        slices.reserveCapacity(Int(nfatArch))
        for i in 0..<Int(nfatArch) {
            let entryOffset = 8 + i * entrySize
            let cpuType = Self.readBE32(from: binaryData, at: entryOffset)
            let cpuSubtype = Self.readBE32(from: binaryData, at: entryOffset + 4)
            let offset: UInt64
            let size: UInt64
            let align: UInt32
            let reserved: UInt32
            if is64BitFat {
                offset = Self.readBE64(from: binaryData, at: entryOffset + 8)
                size = Self.readBE64(from: binaryData, at: entryOffset + 16)
                align = Self.readBE32(from: binaryData, at: entryOffset + 24)
                reserved = Self.readBE32(from: binaryData, at: entryOffset + 28)
            } else {
                offset = UInt64(Self.readBE32(from: binaryData, at: entryOffset + 8))
                size = UInt64(Self.readBE32(from: binaryData, at: entryOffset + 12))
                align = Self.readBE32(from: binaryData, at: entryOffset + 16)
                reserved = 0
            }

            guard offset >= UInt64(headerTableEnd),
                  size >= 4,
                  align <= 20,
                  offset <= UInt64(binaryData.count),
                  size <= UInt64(binaryData.count) - offset else {
                throw MachOReader.Error.malformedLoadCommand(offset: entryOffset)
            }

            slices.append(FatArchSlice(
                cpuType: cpuType,
                cpuSubtype: cpuSubtype,
                offset: offset,
                size: size,
                align: align,
                reserved: reserved
            ))
        }

        var signedSlices: [(meta: FatArchSlice, data: Data)] = []
        var firstUnsupported32Magic: UInt32?
        for slice in slices {
            let start = Int(slice.offset)
            let end = start + Int(slice.size)
            var sliceData = binaryData.subdata(in: start..<end)
            let sliceMagic = sliceData.withUnsafeBytes { raw in
                UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: 0, as: UInt32.self))
            }
            if sliceMagic == GhostCodeConstants.MachO.MH_MAGIC {
                if firstUnsupported32Magic == nil {
                    firstUnsupported32Magic = sliceMagic
                }
                continue
            }
            guard sliceMagic == GhostCodeConstants.MachO.MH_MAGIC_64 else {
                throw MachOReader.Error.invalidMagic(sliceMagic)
            }
            try signThinMachO(
                binaryData: &sliceData,
                infoPlistData: infoPlistData,
                resourceDirData: resourceDirData,
                context: context
            )
            signedSlices.append((meta: slice, data: sliceData))
        }

        guard !signedSlices.isEmpty else {
            throw MachOReader.Error.invalidMagic(firstUnsupported32Magic ?? GhostCodeConstants.MachO.MH_MAGIC)
        }

        let rebuiltHeaderEnd = 8 + signedSlices.count * entrySize
        var output = Data(repeating: 0, count: rebuiltHeaderEnd)
        Self.writeBE32(magic, to: &output, at: 0)
        Self.writeBE32(UInt32(signedSlices.count), to: &output, at: 4)

        for (idx, item) in signedSlices.enumerated() {
            let alignBytes = 1 << Int(item.meta.align)
            let alignedOffset = (output.count + alignBytes - 1) & ~(alignBytes - 1)
            if alignedOffset > output.count {
                output.append(Data(repeating: 0, count: alignedOffset - output.count))
            }

            let newOffset = output.count
            let newSize = item.data.count
            if !is64BitFat && (newOffset > Int(UInt32.max) || newSize > Int(UInt32.max)) {
                throw MachOWriterError.offsetOverflow
            }
            output.append(item.data)

            let entryOffset = 8 + idx * entrySize
            Self.writeBE32(item.meta.cpuType, to: &output, at: entryOffset)
            Self.writeBE32(item.meta.cpuSubtype, to: &output, at: entryOffset + 4)
            if is64BitFat {
                Self.writeBE64(UInt64(newOffset), to: &output, at: entryOffset + 8)
                Self.writeBE64(UInt64(newSize), to: &output, at: entryOffset + 16)
                Self.writeBE32(item.meta.align, to: &output, at: entryOffset + 24)
                Self.writeBE32(item.meta.reserved, to: &output, at: entryOffset + 28)
            } else {
                Self.writeBE32(UInt32(newOffset), to: &output, at: entryOffset + 8)
                Self.writeBE32(UInt32(newSize), to: &output, at: entryOffset + 12)
                Self.writeBE32(item.meta.align, to: &output, at: entryOffset + 16)
            }
        }

        binaryData = output
    }

    private func signThinMachO(
        binaryData: inout Data,
        infoPlistData: Data?,
        resourceDirData: Data?,
        context: ThinSigningContext
    ) throws {
        // 1. Determine base binary size (up to existing LC_CODE_SIGNATURE if present)
        let baseBinaryEnd = getBaseBinarySize(from: binaryData)
        let codeLimit = (baseBinaryEnd + 15) & ~15

        // If binary is smaller than codeLimit, pad with zeroes up to 16-byte boundary
        if binaryData.count < codeLimit {
            binaryData.append(Data(repeating: 0, count: codeLimit - binaryData.count))
        }

        // __TEXT vmsize and file type are unchanged by signature injection, so one read covers both passes.
        let reader = try MachOReader(data: binaryData)
        let execSegLimit = reader.textSegmentVMSize ?? 0
        let isExecutableImage = reader.isExecutableImage
        let dirtyPrefixBytes = MemoryLayout<MachHeader64>.size + Int(reader.header.sizeofcmds) + 16

        let buildCodeDirectory = { (data: Data, hash: CodeDirectoryHash, reusedCD: Data?, dirtyBytes: Int?) in
            CodeDirectoryBuilder.build(
                binaryData: data,
                codeLimit: codeLimit,
                identifier: context.identifier,
                requirementsBlob: context.requirementsBlob,
                xmlEntitlementsBlob: context.xmlEntitlementsBlob,
                derEntitlementsBlob: context.derEntitlementsBlob,
                infoPlistData: infoPlistData,
                resourceDirData: resourceDirData,
                teamID: context.teamID,
                execSegLimit: execSegLimit,
                isExecutableImage: isExecutableImage,
                getTaskAllow: context.getTaskAllow,
                isAdHoc: context.effectiveIsAdHoc,
                hash: hash,
                reusedCodeDirectory: reusedCD,
                dirtyPrefixBytes: dirtyBytes
            )
        }

        // Slot 0 holds the SHA-1 directory only in dual-hash mode; otherwise the SHA-256 directory
        // is slot 0 itself and no alternate is emitted.
        let primaryHash: CodeDirectoryHash = context.codeDirectoryMode == .dualHash ? .sha1 : .sha256

        let buildCodeDirectories = { (data: Data, reusedPrimary: Data?, reusedAlternate: Data?, dirtyBytes: Int?) -> (primary: Data, alternate: Data?) in
            let primary = buildCodeDirectory(data, primaryHash, reusedPrimary, dirtyBytes)
            let alternate = context.codeDirectoryMode == .dualHash
                ? buildCodeDirectory(data, .sha256, reusedAlternate, dirtyBytes)
                : nil
            return (primary, alternate)
        }

        let buildCMSSignatureBlob = { (primaryCD: Data, alternateCD: Data?) throws -> Data? in
            guard let cmsSigner = context.cmsSigner,
                  let leaf = context.leaf,
                  let leafCertificateDER = context.leafCertificateDER else {
                return nil
            }
            let primaryCDHash: Data
            let primarySHA256 = CryptoHelpers.sha256(primaryCD)
            if context.codeDirectoryMode == .dualHash {
                primaryCDHash = CryptoHelpers.sha1(primaryCD)
            } else {
                primaryCDHash = Data(primarySHA256.prefix(CodeDirectoryHash.sha1.hashSize))
            }

            var cdHashes = [primaryCDHash]
            var sha256CDHash = primarySHA256
            if let alternateCD {
                let alternateSHA256 = CryptoHelpers.sha256(alternateCD)
                cdHashes.append(Data(alternateSHA256.prefix(CodeDirectoryHash.sha1.hashSize)))
                sha256CDHash = alternateSHA256
            }

            let request = PKCS7SignatureRequest(
                content: primaryCD,
                certificates: [leafCertificateDER] + AppleCertificateChain.resolvedChain(for: leaf, explicitChain: context.certificateChain),
                cdHashes: cdHashes,
                sha256CDHash: sha256CDHash,
                signatureAlgorithmOID: leaf.signatureAlgorithmOID,
                signatureAlgorithmHasNullParameters: leaf.usesRSA,
                sign: cmsSigner
            )
            return CodeSigningSlot.cmsSignature(try PKCS7Builder.build(request))
        }

        // PASS 1: Build initial SuperBlob to establish exact length and offsets. The CMS always
        // covers the slot 0 directory.
        let (initialCD, initialAlternateCD) = buildCodeDirectories(binaryData, nil, nil, nil)
        let initialSuperBlob = SuperBlobBuilder.build(
            codeDirectory: initialCD,
            requirementsBlob: context.requirementsBlob,
            xmlEntitlementsBlob: context.xmlEntitlementsBlob,
            derEntitlementsBlob: context.derEntitlementsBlob,
            alternateCodeDirectory: initialAlternateCD,
            cmsSignatureBlob: try buildCMSSignatureBlob(initialCD, initialAlternateCD)
        )

        // Inject initial SuperBlob into Mach-O binary
        // This updates Mach-O headers, increments ncmds, updates sizeofcmds & __LINKEDIT,
        // and appends initialSuperBlob at codeLimit.
        try MachOWriter.injectCodeSignature(into: &binaryData, signatureData: initialSuperBlob)

        // PASS 2: Re-calculate only header pages touched by Mach-O injection; reuse remaining page digests.
        let (finalCD, finalAlternateCD) = buildCodeDirectories(binaryData, initialCD, initialAlternateCD, dirtyPrefixBytes)
        let finalSuperBlob = SuperBlobBuilder.build(
            codeDirectory: finalCD,
            requirementsBlob: context.requirementsBlob,
            xmlEntitlementsBlob: context.xmlEntitlementsBlob,
            derEntitlementsBlob: context.derEntitlementsBlob,
            alternateCodeDirectory: finalAlternateCD,
            cmsSignatureBlob: try buildCMSSignatureBlob(finalCD, finalAlternateCD)
        )

        // Overwrite the signature at the end of binaryData in-place
        let sigOffset = binaryData.count - initialSuperBlob.count
        if finalSuperBlob.count == initialSuperBlob.count && sigOffset >= 0 {
            binaryData.replaceSubrange(sigOffset..<binaryData.count, with: finalSuperBlob)
        } else {
            try MachOWriter.injectCodeSignature(into: &binaryData, signatureData: finalSuperBlob)
        }
    }

    private static func readBE32(from data: Data, at offset: Int) -> UInt32 {
        data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: offset, as: UInt32.self)) }
    }

    private static func readBE64(from data: Data, at offset: Int) -> UInt64 {
        data.withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(fromByteOffset: offset, as: UInt64.self)) }
    }

    private static func writeBE32(_ value: UInt32, to data: inout Data, at offset: Int) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { bytes in
            data.replaceSubrange(offset..<(offset + 4), with: bytes)
        }
    }

    private static func writeBE64(_ value: UInt64, to data: inout Data, at offset: Int) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { bytes in
            data.replaceSubrange(offset..<(offset + 8), with: bytes)
        }
    }

    /// The CMS covers a `SecKey` operation, an injected one, or none at all. Ad-hoc signatures have
    /// no CMS, and a real signature without any way to sign is refused rather than emitting a
    /// placeholder nobody can verify.
    private func resolveContentSigner(
        contentSigner: PKCS7ContentSigner?,
        key: SecKey?,
        rawPrivateKey: Data?,
        leaf: X509Certificate?,
        isAdHoc: Bool
    ) throws -> PKCS7ContentSigner? {
        if let contentSigner {
            return contentSigner
        }
        if isAdHoc {
            return nil
        }
        #if canImport(Security)
        if let key {
            return CMSSigner.contentSigner(key: key, usesRSA: leaf?.usesRSA ?? false)
        }
        if let rawPrivateKey {
            let signingKey = try CMSSigner.secKey(fromPrivateKeyDER: rawPrivateKey, usesRSA: leaf?.usesRSA ?? false)
            return CMSSigner.contentSigner(key: signingKey, usesRSA: leaf?.usesRSA ?? false)
        }
        #endif
        throw GhostSignerError.cmsWithoutContentSigner
    }

    private static func resolvedCertificateDER(cert: SecCertificate?, rawCertificate: Data?) -> Data? {
        if let rawCertificate {
            return rawCertificate
        }
        guard let cert else {
            return nil
        }
        let der = CMSSigner.certificateDER(from: cert)
        return der.isEmpty ? nil : der
    }

    public func signBundle(
        appURL: URL,
        provisioningProfileURL: URL? = nil,
        cert: SecCertificate? = nil,
        key: SecKey? = nil,
        rawCertificate: Data? = nil,
        rawPrivateKey: Data? = nil,
        entitlements: [String: Any]? = nil,
        teamID: String? = nil,
        subjectCommonName: String? = nil,
        certificateChain: [Data] = [],
        contentSigner: PKCS7ContentSigner? = nil,
        codeDirectoryMode: CodeDirectoryMode = .sha256Only
    ) throws {
        let fileManager = FileManager.default
        let leafCertificateDER = GhostSigner.resolvedCertificateDER(cert: cert, rawCertificate: rawCertificate)
        let hasSigningKey = key != nil || rawPrivateKey != nil || contentSigner != nil
        let isAdHoc = leafCertificateDER == nil || !hasSigningKey

        // Handle provisioning profile if provided
        let embeddedProvURL = appURL.appendingPathComponent("embedded.mobileprovision")
        if let profileURL = provisioningProfileURL {
            if fileManager.fileExists(atPath: embeddedProvURL.path) {
                try? fileManager.removeItem(at: embeddedProvURL)
            }
            try fileManager.copyItem(at: profileURL, to: embeddedProvURL)
        }

        // 1. Locate Info.plist and read CFBundleIdentifier & CFBundleExecutable
        let infoPlistURL = appURL.appendingPathComponent("Info.plist")
        var bundleID = "GhostCode"
        var exeName: String?
        var infoPlistData: Data? = nil

        if fileManager.fileExists(atPath: infoPlistURL.path) {
            if let data = try? Data(contentsOf: infoPlistURL) {
                infoPlistData = data
                if let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] {
                    if let id = plist["CFBundleIdentifier"] as? String, !id.isEmpty {
                        bundleID = id
                    }
                    if let name = plist["CFBundleExecutable"] as? String, !name.isEmpty {
                        exeName = name
                    }
                }
            }
        }

        // 2. Locate main executable URL
        var mainExecutableURL: URL?
        if let exeName = exeName {
            let candidate = appURL.appendingPathComponent(exeName)
            if fileManager.fileExists(atPath: candidate.path) {
                mainExecutableURL = candidate
            }
        }
        if mainExecutableURL == nil {
            let appBaseName = appURL.deletingPathExtension().lastPathComponent
            let candidate = appURL.appendingPathComponent(appBaseName)
            if fileManager.fileExists(atPath: candidate.path) {
                mainExecutableURL = candidate
                exeName = appBaseName
            }
        }

        guard let executableURL = mainExecutableURL else {
            throw MachOWriterError.fileWriteError("Could not locate main executable in bundle at \(appURL.path)")
        }

        // 3. Determine bundle entitlements: use provided, extract from embedded.mobileprovision if nil, or default
        var profileData: Data? = nil
        if fileManager.fileExists(atPath: embeddedProvURL.path) {
            profileData = try? Data(contentsOf: embeddedProvURL)
        }
        let profile = profileData.flatMap { GhostSigner.provisioningProfileDictionary(from: $0) }
        let profileEntitlements = profile?["Entitlements"] as? [String: Any]

        let bundleEntitlements: [String: Any]
        if let entitlements = entitlements {
            bundleEntitlements = entitlements
        } else if let profileEntitlements, !profileEntitlements.isEmpty {
            bundleEntitlements = profileEntitlements
        } else {
            bundleEntitlements = [
                "get-task-allow": true,
                "application-identifier": bundleID
            ]
        }

        // The team identifier comes from the profile (TeamIdentifier[0]) and is required by every
        // non-ad-hoc signature; fall back to the entitlement that Apple mirrors it into.
        let effectiveTeamID = teamID
            ?? (profile?["TeamIdentifier"] as? [String])?.first
            ?? bundleEntitlements["com.apple.developer.team-identifier"] as? String

        // 4. Sign ALL embedded frameworks, dylibs, and standalone Mach-Os bottom-up anywhere in the bundle
        try signEmbeddedBinaries(
            in: appURL,
            excludingMainExecutable: executableURL,
            cert: cert,
            key: key,
            rawCertificate: rawCertificate,
            rawPrivateKey: rawPrivateKey,
            teamID: effectiveTeamID,
            subjectCommonName: subjectCommonName,
            certificateChain: certificateChain,
            contentSigner: contentSigner,
            isAdHoc: isAdHoc,
            codeDirectoryMode: codeDirectoryMode
        )

        // 5. Sign nested plugins / app extensions
        let plugInsURL = appURL.appendingPathComponent("PlugIns")
        if fileManager.fileExists(atPath: plugInsURL.path) {
            let pluginItems = try? fileManager.contentsOfDirectory(at: plugInsURL, includingPropertiesForKeys: nil)
            for item in pluginItems ?? [] where item.pathExtension.lowercased() == "appex" {
                try signBundle(
                    appURL: item,
                    cert: cert,
                    key: key,
                    rawCertificate: rawCertificate,
                    rawPrivateKey: rawPrivateKey,
                    entitlements: bundleEntitlements,
                    teamID: effectiveTeamID,
                    subjectCommonName: subjectCommonName,
                    certificateChain: certificateChain,
                    contentSigner: contentSigner,
                    codeDirectoryMode: codeDirectoryMode
                )
            }
        }

        // 6. Generate CodeResources via BundleSealer (sealing nested bundles via cdhash + requirement)
        let codeResourcesData = try BundleSealer.generateCodeResources(
            for: appURL,
            executableName: exeName,
            writeToBundle: true,
            sealNestedBundles: true
        )

        // 7. Sign main executable
        var exeData = try Data(contentsOf: executableURL, options: .mappedIfSafe)
        try sign(
            binaryData: &exeData,
            identifier: bundleID,
            entitlements: bundleEntitlements,
            cert: cert,
            key: key,
            rawCertificate: rawCertificate,
            rawPrivateKey: rawPrivateKey,
            infoPlistData: infoPlistData,
            resourceDirData: codeResourcesData,
            teamID: effectiveTeamID,
            subjectCommonName: subjectCommonName,
            certificateChain: certificateChain,
            contentSigner: contentSigner,
            isAdHoc: isAdHoc,
            codeDirectoryMode: codeDirectoryMode
        )
        try exeData.write(to: executableURL, options: .atomic)
    }

    private static func isMachOFile(at url: URL) -> Bool {
        guard let fh = try? FileHandle(forReadingFrom: url) else { return false }
        defer { fh.closeFile() }
        let header = fh.readData(ofLength: 4)
        guard header.count == 4 else { return false }
        let le = header.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: 0, as: UInt32.self)) }
        let be = header.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: 0, as: UInt32.self)) }
        return le == GhostCodeConstants.MachO.MH_MAGIC_64
            || le == GhostCodeConstants.MachO.MH_MAGIC
            || be == GhostCodeConstants.MachO.FAT_MAGIC
            || be == GhostCodeConstants.MachO.FAT_MAGIC_64
    }

    /// Recursively collects and signs all `.framework` bundles, `.dylib` libraries, and standalone
    /// Mach-O binaries anywhere inside `bundleURL` (bottom-up by depth, skipping nested `.app`/`.appex`).
    private func signEmbeddedBinaries(
        in bundleURL: URL,
        excludingMainExecutable mainExecURL: URL,
        cert: SecCertificate?,
        key: SecKey?,
        rawCertificate: Data?,
        rawPrivateKey: Data?,
        teamID: String?,
        subjectCommonName: String?,
        certificateChain: [Data],
        contentSigner: PKCS7ContentSigner?,
        isAdHoc: Bool?,
        codeDirectoryMode: CodeDirectoryMode
    ) throws {
        let fm = FileManager.default
        let canonicalBundleURL = bundleURL.resolvingSymlinksInPath()
        let mainExecPath = mainExecURL.resolvingSymlinksInPath().path

        enum EmbeddedKind {
            case framework(URL, bundleRoot: URL, execURL: URL, bundleID: String, execName: String, infoPlistData: Data?)
            case binary(URL)

            var path: String {
                switch self {
                case .framework(let u, _, _, _, _, _): return u.path
                case .binary(let u): return u.path
                }
            }
            var depth: Int {
                switch self {
                case .framework(let u, _, _, _, _, _): return u.pathComponents.count
                case .binary(let u): return u.pathComponents.count
                }
            }
        }

        var items: [EmbeddedKind] = []
        var frameworkExecPaths = Set<String>([mainExecPath])

        if let enumerator = fm.enumerator(
            at: canonicalBundleURL,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: []
        ) {
            for case let url as URL in enumerator {
                let name = url.lastPathComponent
                if name == "_CodeSignature" || name.hasPrefix(".") {
                    enumerator.skipDescendants()
                    continue
                }
                let rv = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                if rv?.isSymbolicLink == true {
                    continue
                }
                let isDir = rv?.isDirectory == true
                let ext = url.pathExtension.lowercased()

                if isDir {
                    if ext == "app" || ext == "appex" {
                        enumerator.skipDescendants()
                        continue
                    }
                    if ext == "framework" {
                        let defaultName = url.deletingPathExtension().lastPathComponent
                        let currentVerURL = url.appendingPathComponent("Versions/Current")
                        let bundleRoot = fm.fileExists(atPath: currentVerURL.path)
                            ? currentVerURL.resolvingSymlinksInPath()
                            : url

                        var fwBundleID = defaultName
                        var fwExecName = defaultName
                        var fwInfoPlistData: Data? = nil
                        for plistCandidate in [
                            bundleRoot.appendingPathComponent("Info.plist"),
                            bundleRoot.appendingPathComponent("Resources/Info.plist")
                        ] {
                            if let data = try? Data(contentsOf: plistCandidate) {
                                fwInfoPlistData = data
                                if let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] {
                                    if let id = plist["CFBundleIdentifier"] as? String, !id.isEmpty { fwBundleID = id }
                                    if let exe = plist["CFBundleExecutable"] as? String, !exe.isEmpty { fwExecName = exe }
                                }
                                break
                            }
                        }

                        let fwExecURL = bundleRoot.appendingPathComponent(fwExecName).resolvingSymlinksInPath()
                        if fm.fileExists(atPath: fwExecURL.path), Self.isMachOFile(at: fwExecURL) {
                            frameworkExecPaths.insert(fwExecURL.path)
                            items.append(.framework(url, bundleRoot: bundleRoot, execURL: fwExecURL, bundleID: fwBundleID, execName: fwExecName, infoPlistData: fwInfoPlistData))
                        }
                    }
                    continue
                }

                let resolvedPath = url.resolvingSymlinksInPath().path
                if frameworkExecPaths.contains(resolvedPath) {
                    continue
                }
                if ext == "dylib" || Self.isMachOFile(at: url) {
                    items.append(.binary(url))
                }
            }
        }

        // Remove any .binary entries that turned out to be framework executables discovered later
        items.removeAll { item in
            if case .binary(let u) = item {
                return frameworkExecPaths.contains(u.resolvingSymlinksInPath().path)
            }
            return false
        }

        // Sort deepest first (bottom-up), then deterministic path order
        items.sort { lhs, rhs in
            if lhs.depth != rhs.depth { return lhs.depth > rhs.depth }
            return lhs.path < rhs.path
        }

        for item in items {
            switch item {
            case .framework(_, let bundleRoot, let fwExecURL, let fwBundleID, let fwExecName, let fwInfoPlistData):
                let fwCodeResources = try BundleSealer.generateCodeResources(
                    for: bundleRoot,
                    executableName: fwExecName,
                    writeToBundle: true,
                    sealNestedBundles: true
                )
                var fwData = try Data(contentsOf: fwExecURL, options: .mappedIfSafe)
                try sign(
                    binaryData: &fwData,
                    identifier: fwBundleID,
                    entitlements: nil,
                    cert: cert,
                    key: key,
                    rawCertificate: rawCertificate,
                    rawPrivateKey: rawPrivateKey,
                    infoPlistData: fwInfoPlistData,
                    resourceDirData: fwCodeResources,
                    teamID: teamID,
                    subjectCommonName: subjectCommonName,
                    certificateChain: certificateChain,
                    contentSigner: contentSigner,
                    isAdHoc: isAdHoc,
                    codeDirectoryMode: codeDirectoryMode
                )
                try fwData.write(to: fwExecURL, options: .atomic)
            case .binary(let binURL):
                let binName = binURL.deletingPathExtension().lastPathComponent
                try sign(
                    binaryURL: binURL,
                    identifier: binName,
                    entitlements: nil,
                    cert: cert,
                    key: key,
                    rawCertificate: rawCertificate,
                    rawPrivateKey: rawPrivateKey,
                    teamID: teamID,
                    subjectCommonName: subjectCommonName,
                    certificateChain: certificateChain,
                    contentSigner: contentSigner,
                    isAdHoc: isAdHoc,
                    codeDirectoryMode: codeDirectoryMode
                )
            }
        }
    }

    /// Parses the XML plist embedded inside a CMS-wrapped provisioning profile.
    public static func provisioningProfileDictionary(from data: Data) -> [String: Any]? {
        guard let str = String(data: data, encoding: .isoLatin1),
              let startRange = str.range(of: "<plist", options: .caseInsensitive),
              let endRange = str.range(of: "</plist>", options: [.caseInsensitive, .backwards]),
              startRange.lowerBound < endRange.upperBound else {
            return nil
        }
        let xmlSubstring = str[startRange.lowerBound..<endRange.upperBound]
        guard let xmlData = xmlSubstring.data(using: .utf8),
              let plist = try? PropertyListSerialization.propertyList(from: xmlData, options: [], format: nil) as? [String: Any] else {
            return nil
        }
        return plist
    }

    /// Extracts the Entitlements dictionary from an embedded.mobileprovision or provisioning profile data.
    public static func extractEntitlements(fromMobileProvisionData data: Data) -> [String: Any]? {
        provisioningProfileDictionary(from: data)?["Entitlements"] as? [String: Any]
    }

    /// The provisioning profile's team ID, which `TeamIdentifier` stores as an array whose first
    /// entry is authoritative. Required for any non-ad-hoc CodeDirectory's `teamOffset`.
    public static func extractTeamIdentifier(fromMobileProvisionData data: Data) -> String? {
        guard let profile = provisioningProfileDictionary(from: data) else {
            return nil
        }
        if let team = (profile["TeamIdentifier"] as? [String])?.first, !team.isEmpty {
            return team
        }
        return (profile["Entitlements"] as? [String: Any])?["com.apple.developer.team-identifier"] as? String
    }

    private func getBaseBinarySize(from data: Data) -> Int {
        guard data.count >= 32 else { return data.count }

        let ncmds = data.withUnsafeBytes { raw in
            UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: 16, as: UInt32.self))
        }
        let sizeofcmds = data.withUnsafeBytes { raw in
            UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: 20, as: UInt32.self))
        }

        let maxOffset = min(data.count, 32 + Int(sizeofcmds))
        var offset = 32

        for _ in 0..<ncmds {
            guard offset + 8 <= maxOffset else { break }
            let cmd = data.withUnsafeBytes { raw in
                UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
            }
            let cmdsize = data.withUnsafeBytes { raw in
                UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset + 4, as: UInt32.self))
            }

            guard cmdsize >= 8, offset + Int(cmdsize) <= maxOffset else { break }

            if cmd == MachOConstants.LC_CODE_SIGNATURE {
                guard cmdsize >= 16 else { break }
                let dataoff = data.withUnsafeBytes { raw in
                    UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset + 8, as: UInt32.self))
                }
                if dataoff > 0 && Int(dataoff) <= data.count {
                    return Int(dataoff)
                }
            }

            offset += Int(cmdsize)
        }

        return data.count
    }
}
