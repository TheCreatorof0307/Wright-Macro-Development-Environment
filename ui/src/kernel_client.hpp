#pragma once

#include <QByteArray>
#include <QElapsedTimer>
#include <QHash>
#include <QLocalSocket>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QThread>
#include <QList>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

namespace wright::ipc {

inline constexpr std::size_t kMaxFrameBytes = 16u * 1024u * 1024u;
inline constexpr std::size_t kShmMaxPayloadBytes = (2u * 1024u * 1024u) - 4096u - 64u;
inline constexpr std::size_t kMaxDecodeDepth = 32u;
/// p50 round-trip SLA for SHM IPC, enforced by the client self-test, UI
/// smoke gate, and F6 idle bench protocol (warmup, N>=10,000, load check).
/// Rebaselined to 10 us by measured ADR: docs/adr/2026-12-18-f6-shm-latency-sla.md
/// (5 us sat inside live-desktop median variation: 4.7-5.4 us across runs).
inline constexpr uint64_t kShmLatencySlaNs = 10'000;

struct MsgValue;
using MsgArray = std::vector<MsgValue>;
using MsgMap = std::vector<std::pair<MsgValue, MsgValue>>;

struct MsgValue {
    using Storage = std::variant<
        std::nullptr_t,
        bool,
        int64_t,
        uint64_t,
        QString,
        QByteArray,
        MsgArray,
        MsgMap>;

    Storage data{nullptr};

    MsgValue() = default;
    MsgValue(std::nullptr_t) : data(nullptr) {}
    MsgValue(bool v) : data(v) {}
    MsgValue(int64_t v) : data(v) {}
    MsgValue(uint64_t v) : data(v) {}
    MsgValue(QString v) : data(std::move(v)) {}
    MsgValue(QByteArray v) : data(std::move(v)) {}
    MsgValue(MsgArray v) : data(std::move(v)) {}
    MsgValue(MsgMap v) : data(std::move(v)) {}

    static MsgValue fromStr(const char* s) { return MsgValue(QString::fromUtf8(s)); }

    bool operator==(const MsgValue& other) const = default;
};

[[nodiscard]] std::optional<QByteArray> encodeFrame(const MsgValue& val);
[[nodiscard]] std::optional<MsgValue> decodeFrame(const QByteArray& framed);

struct ProximitySpan {
    QString kind;
    uint32_t startByte{0};
    uint32_t endByte{0};
    uint8_t hop{0};
    QString sha256;
};

struct PingResult {
    bool ok{false};
    QString status;
    QString version;
    uint64_t indexedTools{0};
    uint64_t canonicalPathDirs{0};
    uint64_t duplicatePathDirsSkipped{0};
    uint64_t rawPathEntriesSkipped{0};
    uint64_t uniqueInodes{0};
    QString error;
};

struct AgentProviderInfo {
    QString id;
    QString label;
    QString dialect;
    QString defaultBaseUrl;
    QString auth;
    QString defaultHeader;
};

struct AgentProvidersResult {
    bool ok{false};
    std::vector<AgentProviderInfo> providers;
    QString error;
};

struct VaultProviderEntry {
    QString providerId;
    uint64_t updatedEpochMs{0};
};

struct VaultStatusResult {
    bool ok{false};
    bool unlocked{false};
    uint64_t credentialCount{0};
    std::vector<VaultProviderEntry> providers;
    QString vaultPath;
    bool vaultExists{false};
    QString error;
};

struct ProviderCredential {
    bool ok{false};
    QString providerId;
    QString label;
    QString headerName;
    QString secret;
    uint64_t updatedEpochMs{0};
    QString code;
    QString error;
};

struct AgentProviderMutationResult {
    bool ok{false};
    bool removed{false};
    QString code;
    QString error;
};

struct OpenBufferResult {
    bool ok{false};
    QString path;
    uint64_t byteLen{0};
    uint64_t fullByteLen{0};
    bool truncatedReadOnly{false};
    uint64_t lineCount{0};
    QString sha256;
    std::vector<ProximitySpan> spans;
    QString error;
};

struct ProximityResult {
    bool ok{false};
    QString path;
    uint32_t byteOffset{0};
    std::vector<ProximitySpan> localBody;
    std::vector<ProximitySpan> moduleSig;
    QString error;
};

struct PremiseViolation {
    QString kind;
    QString detail;
};

struct PremiseResult {
    bool ok{false};
    std::vector<PremiseViolation> violations;
    QString error;
};

struct CapabilityEntry {
    QString name;
    QString path;
    QString canonicalPath;
    uint8_t tier{2};
    bool shadowed{false};
    QString sha256;
    QString source;
};

struct SearchCapabilitiesResult {
    bool ok{false};
    std::vector<CapabilityEntry> results;
    QString error;
};

struct ExecCapabilityResult {
    bool ok{false};
    int64_t exitCode{-1};
    QString stdoutText;
    QString stderrText;
    QString sha256;
    uint8_t tier{2};
    QString error;
};

struct VcsOperation {
    int64_t seq{0};
    QString opHash;
    QString parentOpHash;
    QString kind;
    QString treeHash;
    QString astMerkleHash;
    QString premiseReceiptHash;
    QString message;
    int64_t timestampNs{0};
};

struct WorkspaceProvisionResult {
    bool ok{false};
    QString workspaceRoot;
    QString error;
};

struct VcsInitResult {
    bool ok{false};
    VcsOperation op;
    QString opHash;
    QString treeHash;
    QString astMerkleHash;
    QString error;
};

struct VcsSnapshotResult {
    bool ok{false};
    VcsOperation op;
    QString opHash;
    QString treeHash;
    QString astMerkleHash;
    uint64_t fileCount{0};
    uint64_t totalChunks{0};
    uint64_t newChunks{0};
    uint64_t reusedChunks{0};
    uint64_t bytesIngested{0};
    QString error;
};

struct VcsSymbolDelta {
    QString path;
    QString kind;
    QString symbol;
    QString status;  // ADDED | REMOVED | MODIFIED | REORDERED | FORMATTED_ONLY
    std::optional<uint64_t> oldOrdinal;
    std::optional<uint64_t> newOrdinal;
};

struct VcsDiffSummary {
    uint64_t added{0};
    uint64_t removed{0};
    uint64_t modified{0};
    uint64_t reordered{0};
    uint64_t formattedOnly{0};
};

struct VcsDiffResult {
    bool ok{false};
    QString baseOp;
    QString targetOp;
    VcsDiffSummary summary;
    std::vector<VcsSymbolDelta> deltas;
    QString error;
};

struct VcsCommitResult {
    bool ok{false};
    VcsOperation op;
    QString opHash;
    QString premiseReceiptHash;
    QString treeHash;
    QString astMerkleHash;
    std::vector<PremiseViolation> violations;
    QString error;
};

struct VcsLogResult {
    bool ok{false};
    std::vector<VcsOperation> entries;
    QString error;
};

struct VcsRestoreResult {
    bool ok{false};
    VcsOperation op;
    QString opHash;
    QString restoredFrom;
    uint64_t filesWritten{0};
    uint64_t filesRemoved{0};
    uint64_t chunksVerified{0};
    QString error;
};

struct VcsMergeConflict {
    QString path;
    QString symbolName;
    QString nodeKind;
    QString reason;
    QString preview;
};

struct VcsMergeResult {
    bool ok{false};
    QString status;  // CLEAN | CONFLICT | PREMISE_REJECTED
    std::vector<VcsMergeConflict> conflicts;
    std::vector<PremiseViolation> violations;
    uint64_t mergedFiles{0};
    uint64_t autoMergedSymbols{0};
    QString opHash;
    std::optional<VcsOperation> op;
    QString error;
};

struct VcsGitExportResult {
    bool ok{false};
    uint64_t exportedCommits{0};
    QString headGitOid;
    QString branch;
    QString error;
};

struct VcsGitImportResult {
    bool ok{false};
    uint64_t importedCommits{0};
    QString headOpHash;
    QString treeHash;
    QString astMerkleHash;
    QString error;
};

struct WatchWorkspaceResult {
    bool ok{false};
    uint64_t watchedDirs{0};
    uint64_t ignoreRules{0};
    uint64_t fsGeneration{0};
    QString error;
};

struct TransactionFileWrite {
    QString path;
    QString newContent;
};

struct VerifiedTransactionResult {
    bool ok{false};
    bool applied{false};
    QString status;  // APPLIED | PREMISE_REJECTED | PATH_REJECTED
    uint64_t filesWritten{0};
    QString snapshotOpHash;
    std::vector<PremiseViolation> violations;
    QString error;
};

struct SemanticNode {
    QString relPath;
    QString language;
    QString symbolName;
    QString nodeKind;
    uint64_t lineStart{0};
    uint64_t lineEnd{0};
    bool crossFfi{false};
};

struct IndexWorkspaceGraphResult {
    bool ok{false};
    uint64_t filesIndexed{0};
    uint64_t symbols{0};
    uint64_t refEdges{0};
    uint64_t ffiEdges{0};
    uint64_t indexUs{0};
    std::vector<SemanticNode> topSymbols;
    QString error;
};

struct NhopProximityResult {
    bool ok{false};
    bool ffiBoundaryCrossed{false};
    uint64_t totalBlastRadius{0};
    std::vector<std::vector<SemanticNode>> hops;
    QString error;
};

struct SymbolDefinition {
    QString relPath;
    QString language;
    QString symbolName;
    QString nodeKind;
    uint64_t lineStart{0};
    uint64_t lineEnd{0};
    bool isFfiBoundary{false};
};

struct SymbolReference {
    QString relPath;
    QString enclosingSymbol;
    QString targetName;
    uint64_t byteStart{0};
    uint64_t line{0};
    uint64_t col{0};
};

struct FindReferencesResult {
    bool ok{false};
    std::vector<SymbolDefinition> definitions;
    std::vector<SymbolReference> references;
    QString error;
};

struct TsQueryHit {
    QString captureName;
    QString nodeType;
    uint64_t startRow{0};
    uint64_t endRow{0};
    uint64_t startByte{0};
    uint64_t endByte{0};
    QString text;
};

struct PremiseAstResult {
    bool ok{false};
    QString lang;
    QString astPremiseHash;
    std::vector<PremiseViolation> violations;
    std::vector<TsQueryHit> queryHits;
    QString error;
};

struct VerifyAndAttestResult {
    bool ok{false};
    bool attested{false};
    QString status;  // ATTESTED | PREMISE_REJECTED | POLICY_BLOCKED | EXEC_PROOF_FAILED
    QString execProofHash;
    QString opHash;
    int64_t exitCode{-1};
    QString stdoutText;
    QString stderrText;
    std::vector<PremiseViolation> violations;
    QString error;
};

struct JobSpawnResult {
    bool ok{false};
    uint64_t jobId{0};
    int64_t pid{0};
    QString tool;
    uint8_t tier{2};
    QString sha256;
    bool usePty{false};
    QString code;
    QString error;
};

struct JobReadResult {
    bool ok{false};
    uint64_t jobId{0};
    QString state;  // running | exited | cancelled | timed_out
    bool running{false};
    bool exited{false};
    std::optional<int64_t> exitCode;
    std::optional<int64_t> signal;
    QString chunk;
    QByteArray rawData;
    uint64_t nextOffset{0};
    uint64_t streamOffset{0};
    uint64_t headOffset{0};
    uint64_t droppedBytes{0};
    QString error;
};

struct JobWriteResult {
    bool ok{false};
    uint64_t bytesWritten{0};
    QString error;
};

struct JobResizeResult {
    bool ok{false};
    QString error;
};

struct JobCancelResult {
    bool ok{false};
    bool reaped{false};
    std::optional<int64_t> exitCode;
    QString error;
};

struct DiagnosticItem {
    QString file;
    uint64_t line{0};
    uint64_t col{0};
    QString severity;
    QString code;
    QString tool;
    QString message;
};

struct JobDiagnosticsResult {
    bool ok{false};
    std::vector<DiagnosticItem> diagnostics;
    QString error;
};

struct JobSummaryItem {
    uint64_t jobId{0};
    int64_t pid{0};
    QString tool;
    QString tier;
    QString sha256;
    bool usePty{false};
    QString state;
    std::optional<int64_t> exitCode;
    uint64_t streamOffset{0};
    uint64_t droppedBytes{0};
    uint64_t diagCount{0};
};

struct JobListResult {
    bool ok{false};
    std::vector<JobSummaryItem> jobs;
    QString error;
};

struct EccScrubResult {
    bool ok{false};
    uint64_t scanned{0};
    uint64_t healthy{0};
    uint64_t healed{0};
    uint64_t uncorrectable{0};
    uint64_t missingParity{0};
    QStringList healedHashes;
    QStringList uncorrectableHashes;
    uint64_t scrubUs{0};
    QString error;
};

struct AbiTypeViolation {
    QString file;
    uint64_t line{0};
    QString symbol;
    QString violationKind;
    QString expectedAbi;
    QString actualAbi;
};

struct CompilerCheckStatus {
    QString language;
    QString tool;
    QString target;
    bool ok{false};
    int64_t exitCode{-1};
    QString diagnostics;
};

struct EnforceTypesResult {
    bool ok{false};
    uint64_t filesChecked{0};
    uint64_t ffiPairsChecked{0};
    std::vector<AbiTypeViolation> violations;
    std::vector<CompilerCheckStatus> compilerChecks;
    QString typeReceiptHash;
    uint64_t enforceUs{0};
    QString error;
};

struct ThermalZoneInfo {
    QString zone;
    QString sensorType;
    int64_t tempMc{0};
};

struct HwmonSensorInfo {
    QString driver;
    QString label;
    int64_t tempMc{0};
    std::optional<int64_t> critMc;
    std::optional<int64_t> maxMc;
};

struct DriftedBinaryInfo {
    QString name;
    QString path;
    QString expectedSha256;
    QString actualSha256;
};

struct SystemProbeResult {
    bool ok{false};
    int64_t maxTempMc{0};
    int64_t thermalCeilingMc{88000};
    bool thermalThrottled{false};
    std::vector<ThermalZoneInfo> thermalZones;
    double primaryTempC{0.0};
    QString primarySensorDriver;
    QString primarySensorLabel;
    std::optional<double> primaryCritC;
    std::vector<HwmonSensorInfo> hwmonSensors;
    QString throttleState{QStringLiteral("NOMINAL")};
    std::optional<uint64_t> pkgThrottleTotal;
    uint64_t pkgThrottleDelta{0};
    std::optional<uint64_t> coreThrottleTotal;
    uint64_t coreThrottleDelta{0};
    std::optional<uint64_t> cpuCurMhz;
    std::optional<uint64_t> cpuMaxMhz;
    QString cpuGovernor;
    uint64_t hostMemTotalKib{0};
    uint64_t hostMemAvailableKib{0};
    uint64_t hostMemUsedKib{0};
    double hostMemUsedPct{0.0};
    uint64_t vmRssKib{0};
    uint64_t kernelVmHwmKib{0};
    uint64_t openFds{0};
    uint64_t shmCrc32cErrors{0};
    uint64_t shmCrcFramesChecked{0};
    uint64_t binariesChecked{0};
    uint64_t binaryCheckMs{0};
    uint64_t indexedTools{0};
    uint64_t canonicalPathDirs{0};
    uint64_t duplicatePathDirsSkipped{0};
    std::vector<DriftedBinaryInfo> driftedBinaries;
    QStringList missingBinaries;
    QString error;
};

struct JobProbeResult {
    bool ok{false};
    uint64_t jobId{0};
    int64_t pid{0};
    bool running{false};
    uint64_t vmRssKib{0};
    uint64_t threads{0};
    uint64_t openFds{0};
    uint64_t readBytes{0};
    uint64_t writeBytes{0};
    QString error;
};

struct AirgapProbeResult {
    bool ok{false};
    bool isolated{false};
    QString isolationMode;
    int64_t exitCode{-1};
    bool networkBlocked{false};
    QStringList networkEvents;
    QString stdoutText;
    QString stderrText;
    QString error;
};

struct SynthesisViolationItem {
    QString kind;
    QString detail;
};

struct QuarantinedPatchResult {
    bool ok{false};
    QString patchId;
    QString targetPath;
    QString unifiedDiff;
    QString synthesizedContent;
    bool premiseOk{false};
    bool typeCheckOk{false};
    std::vector<SynthesisViolationItem> violations;
    QString patchSha256;
    bool requiresOperatorCommit{true};
    uint64_t synthUs{0};
    QString error;
};

struct SynthesisPluginResult {
    bool ok{false};
    QString code;
    bool seccompEnforced{false};
    bool networkBlocked{false};
    QStringList blockedSyscalls;
    int64_t exitCode{-1};
    bool timedOut{false};
    bool outputTruncated{false};
    QString stdoutText;
    QString stderrText;
    std::optional<QuarantinedPatchResult> patch;
    uint64_t elapsedUs{0};
    QString error;
};

// M18 Autonomous Synthesis DAG Pipeline & Sovereign NMI Bridge
struct PipelineStepRecord {
    uint64_t stepId{0};
    QString stage;
    QString label;
    QString toolName;
    QStringList args;
    QString status;
    uint64_t durationMs{0};
    std::optional<int64_t> exitCode;
    QString summary;
    QString stdoutTail;
    QString stderrTail;
};

struct BundlePatchItemRecord {
    QString verificationStatus;
    QString rationale;
    QuarantinedPatchResult patch;
};

struct QuarantinedPatchBundleResult {
    bool ok{false};
    QString bundleId;
    QString status;
    QString goal;
    QString source;
    QString bundleSha256;
    uint64_t verifiedCount{0};
    uint64_t rejectedCount{0};
    std::vector<BundlePatchItemRecord> items;
    QString code;
    QString error;
};

struct AgentSessionState {
    bool ok{false};
    bool attached{false};
    QString sessionId;
    QString agentName;
    QStringList capabilities;
    bool allowAgents{false};
    QString mode{QStringLiteral("LOCAL DETERMINISTIC MODE")};
    uint64_t proposalsSubmitted{0};
    QString lastBundleId;
    QString code;
    QString error;
};

struct ProposalFileWrite {
    QString path;
    QString newContent;
    QString rationale;
};

struct PipelineRunResult {
    bool ok{false};
    QString pipelineId;
    QString recipeId;
    QString goal;
    QString state;
    QString code;
    QString thermalTempC;
    bool thermalThrottled{false};
    uint64_t concurrencyCap{2};
    uint64_t currentStepIdx{0};
    uint64_t observedFiles{0};
    uint64_t observedSymbols{0};
    uint64_t observedFfiEdges{0};
    uint64_t diagnosticErrors{0};
    uint64_t diagnosticWarnings{0};
    uint64_t filesWritten{0};
    QString snapshotOpHash;
    std::vector<PipelineStepRecord> steps;
    std::optional<QuarantinedPatchBundleResult> bundle;
    std::optional<AgentSessionState> agentSession;
    QString error;
};

struct ApplyBundleResult {
    bool ok{false};
    bool applied{false};
    QString status;
    QString bundleId;
    uint64_t filesWritten{0};
    QString snapshotOpHash;
    QStringList appliedPaths;
    QString error;
};

// M19 Language-Agnostic Code Intelligence & Air-Gapped LSP Multiplexer
struct CompletionItem {
    QString label;
    QString kind;
    QString detail;
    QString insertText;
    QString source;
    int64_t score{0};
};

struct CompletionResult {
    bool ok{false};
    std::vector<CompletionItem> items;
    QString error;
};

struct HoverInfo {
    bool ok{false};
    bool found{false};
    QString symbol;
    QString kind;
    QString signature;
    QString filePath;
    uint32_t line{1};
    QString language;
    QString ffiNote;
    QString premiseNote;
    QString source;
    QString error;
};

struct DefinitionLocation {
    QString filePath;
    uint32_t line{1};
    uint32_t col{1};
    QString symbol;
    QString language;
    QString nodeKind;
    bool isFfiCross{false};
    QStringList previewLines;
};

struct DefinitionResult {
    bool ok{false};
    std::vector<DefinitionLocation> locations;
    QString error;
};

struct InlineDiagnostic {
    uint32_t line{1};
    uint32_t colStart{1};
    uint32_t colEnd{2};
    QString severity;  // ERROR | WARN | INFO
    QString code;
    QString message;
    QString source;    // Premise | FFI | LSP
};

struct InlineDiagnosticsResult {
    bool ok{false};
    std::vector<InlineDiagnostic> diagnostics;
    QString error;
};

struct QuickFixAction {
    QString id;
    QString title;
    QString transform;
    QString targetSymbol;
    QString description;
    std::optional<QuarantinedPatchResult> patch;
};

struct QuickFixesResult {
    bool ok{false};
    std::vector<QuickFixAction> fixes;
    QString error;
};

struct LspServerInfo {
    QString language;
    QString binaryName;
    QString binaryPath;
    bool installed{false};
    uint32_t activePid{0};
    bool running{false};
    uint64_t timedOutCount{0};
    uint64_t requestsServed{0};
    QString lastError;
};

struct LspStatusResult {
    bool ok{false};
    QString mode;
    std::vector<LspServerInfo> servers;
    uint64_t tierAQueries{0};
    uint64_t tierBQueries{0};
    uint64_t tierBFallbacks{0};
    QString error;
};

struct EffortProfileInfo {
    QString name;
    QString label;
    QString description;
};

struct EffortStatusResult {
    bool ok{false};
    QString profile;
    QString label;
    QString description;
    QString safetyCeiling;
    bool persisted{false};
    bool changed{false};
    bool restartRequired{false};
    uint64_t workloadBudgetBytes{0};
    uint64_t uiWorkloadBudgetBytes{0};
    uint64_t workloadMaxLeases{0};
    std::vector<EffortProfileInfo> profiles;
    QString error;
};

// Workload Interconnect general-ledger leases (kernel domain: kernel:*, UI domain: ui:*).
struct WorkloadAllocateResult {
    bool ok{false};
    QString code;
    QString leaseId;
    QString owner;
    QString cls;
    uint64_t bytes{0};
    uint64_t queueWaitMs{0};
    uint64_t ledgerSeq{0};
    QString entryHash;
    QString error;
};

struct WorkloadReleaseResult {
    bool ok{false};
    QString code;
    uint64_t ledgerSeq{0};
    QString entryHash;
    QString error;
};

// M20 Flagship Major Upgrade: GDB/MI3 Debugger, Visual Git Workbench, Workspace Search/Replace
struct DebugBreakpointInfo {
    bool ok{false};
    QString id;
    QString file;
    uint32_t line{0};
    bool verified{false};
    QString addr;
    QString error;
};

struct DebugStackFrame {
    uint32_t level{0};
    QString func;
    QString file;
    uint32_t line{0};
    QString addr;
};

struct DebugVarInfo {
    QString name;
    QString typeName;
    QString value;
};

struct DebugRegisterInfo {
    QString name;
    QString value;
};

struct DebugLaunchResult {
    bool ok{false};
    QString sessionId;
    QString state;
    QString stopReason;
    QString file;
    uint32_t line{0};
    QString func;
    std::vector<DebugBreakpointInfo> breakpoints;
    QStringList output;
    QString error;
};

struct DebugStepResult {
    bool ok{false};
    QString sessionId;
    QString state;
    QString stopReason;
    QString file;
    uint32_t line{0};
    QString func;
    QStringList output;
    QString error;
};

struct DebugInspectResult {
    bool ok{false};
    std::vector<DebugStackFrame> frames;
    std::vector<DebugVarInfo> locals;
    std::vector<DebugVarInfo> watches;
    std::vector<DebugRegisterInfo> registers;
    QString memoryAddr;
    QString memoryHex;
    QString error;
};

struct GitFileStatusItem {
    QString path;
    QString indexStatus;
    QString worktreeStatus;
    QString badge;
    bool staged{false};
    bool unstaged{false};
};

struct GitStatusResult {
    bool ok{false};
    bool isRepo{false};
    QString repoRoot;
    QString branch;
    QString headShort;
    std::vector<GitFileStatusItem> files;
    QString error;
};

struct GitHunkItem {
    uint32_t hunkIndex{0};
    QString header;
    QStringList lines;
    QString patchText;
};

struct GitDiffHunksResult {
    bool ok{false};
    std::vector<GitHunkItem> hunks;
    QString error;
};

struct GitBranchItem {
    QString name;
    bool current{false};
};

struct GitBranchesResult {
    bool ok{false};
    std::vector<GitBranchItem> branches;
    QString error;
};

struct GitLogItem {
    QString graph;
    QString shortHash;
    QString refs;
    QString author;
    QString date;
    QString subject;
};

struct GitLogResult {
    bool ok{false};
    std::vector<GitLogItem> entries;
    QString error;
};

struct GitBlameItem {
    uint32_t line{0};
    QString shortHash;
    QString author;
    QString date;
    QString summary;
};

struct GitBlameResult {
    bool ok{false};
    std::vector<GitBlameItem> lines;
    QString error;
};

struct GitOpResult {
    bool ok{false};
    QString commitSha;
    QString error;
};

struct WorkspaceSearchMatch {
    QString file;
    uint32_t line{0};
    uint32_t col{0};
    QString lineText;
    uint32_t matchStart{0};
    uint32_t matchEnd{0};
};

struct WorkspaceSearchResult {
    bool ok{false};
    std::vector<WorkspaceSearchMatch> matches;
    QString error;
};

struct WorkspaceReplaceResult {
    bool ok{false};
    uint64_t filesTouched{0};
    uint64_t totalReplacements{0};
    QuarantinedPatchBundleResult bundle;
    QString error;
};

// ---- Compliance posture & evidence (typed async results) ----
/// One compliance control row from `compliance_status`. All fields are required
/// strings in a well-formed kernel response.
struct ComplianceControlInfo {
    QString id;
    QString framework;
    QString title;
    QString state;
    QString evidence;
};

struct ComplianceStatusResult {
    bool ok{false};
    std::vector<ComplianceControlInfo> controls;
    QString auditHead;
    QString auditAnchor;
    uint64_t auditRecords{0};
    uint64_t auditRetained{0};
    uint64_t auditCap{0};
    uint64_t generatedEpochMs{0};
    bool auditVerified{false};
    bool auditPersisted{false};
    QString error;
};

struct ComplianceEvidenceResult {
    bool ok{false};
    QString artifactId;
    QString head;
    uint64_t revision{0};
    QString error;
};

class WrightKernelClient : public QObject {
    Q_OBJECT

public:
    explicit WrightKernelClient(QObject* parent = nullptr);
    ~WrightKernelClient() override;

    [[nodiscard]] static QString defaultSocketPath();

    bool connectToKernel(
        const QString& socketPath = defaultSocketPath(),
        int timeoutMs = 3000,
        bool negotiateShm = true);
    /// Deterministically close the UDS socket and any attached SHM memfd/mapping
    /// for this connection, and cancel all outstanding async RPCs for the old
    /// connection generation. Cancelled callbacks are marshalled asynchronously
    /// (never invoked inline) with error "CANCELLED". Safe to call repeatedly and
    /// cannot deadlock with cancelAllAsyncRpc().
    void disconnectFromKernel();
    [[nodiscard]] bool isConnected() const;
    [[nodiscard]] bool isShmAttached() const;
    [[nodiscard]] const QString& sessionToken() const { return sessionToken_; }
    void setSessionToken(const QString& token) { sessionToken_ = token; }
    void clearSessionToken() { sessionToken_.clear(); }
    /// Attach directly to a slot-specific SHM ring `shmName` returned by `rde_session_open(..., request_shm=true)`.
    // ---- M21 v2.1.0 RDE session / slot / audit / shell-profile IPC ----
    struct RdeSession {
        QString sessionId; QString sessionToken; QString actorId; QString role;
        uint8_t tier{0}; QString label; bool revoked{false}; int shmSlot{-1}; bool shmAttached{false}; QString shmName;
        QString keyFingerprint;
    };
    struct RdeShmSlot {
        uint16_t slotId{0}; QString state; QString actorId; QString sessionId;
        uint64_t framesRx{0}; uint64_t framesTx{0}; uint64_t crcFramesChecked{0}; uint64_t crcErrors{0};
    };
    struct RdeAuditEvent {
        uint64_t seq{0}; QString actorId; QString role; uint8_t tier{0};
        QString method; QString decision; QString entryHash; QString detail;
    };
    struct ShellProfile { QString id; QString label; QString path; bool isDefault{false}; };
    /// Safe public view of an enrolled principal (mirrors `EnrolledPrincipal` in rbac.rs).
    /// Never carries secret material: no token hash, signing key, or bearer secret fields exist here.
    struct RdePrincipalInfo {
        QString principalId; QString actorId; QString role;
        uint8_t tier{0}; bool revoked{false}; uint64_t createdEpochMs{0};
        QString keyFingerprint;
    };
    struct RdePrincipalEnrollResult {
        bool ok{false}; QString principalId; QString actorId; QString role;
        uint8_t tier{0}; QString keyFingerprint;
        /// One-time bearer secret returned exactly once by `rde_principal_enroll` (mirrors the
        /// CLI `principal_secret` field). Callers must display it once and never persist or log it.
        QString principalSecret;
        uint64_t createdEpochMs{0}; bool revoked{false}; QString error;
    };
    struct RdePrincipalListResult {
        bool ok{false}; QList<RdePrincipalInfo> principals; QString error;
    };
    struct RdePrincipalRevokeResult {
        bool ok{false}; QString principalId; uint64_t revokedSessions{0}; QString error;
    };

    bool rdeSessionOpen(const QString& actorId, const QString& role, uint8_t requestedTier,
                        const QString& label, bool requestShm, RdeSession& out, QString& err,
                        int timeoutMs = 10000, bool attachSlotToSelf = true);
    bool rdePrincipalAuth(const QString& principalSecret, const QString& label,
                          RdeSession& out, QString& err, int timeoutMs = 5000);
    /// Enrolled-principal management (all Tier3-gated on the kernel; enroll additionally
    /// requires a live Tier-3 HumanOperator session). The enroll result's `principalSecret`
    /// is a one-time bearer secret: show it once, never persist or log it.
    [[nodiscard]] RdePrincipalEnrollResult rdePrincipalEnroll(
        const QString& actorId, const QString& role, uint8_t tier, int timeoutMs = 5000);
    [[nodiscard]] RdePrincipalListResult rdePrincipalList(int timeoutMs = 5000);
    [[nodiscard]] RdePrincipalRevokeResult rdePrincipalRevoke(
        const QString& principalId,
        const QString& reason = QStringLiteral("operator revocation"),
        int timeoutMs = 5000);
    bool rdeSessionClose(const QString& sessionId, int timeoutMs = 5000);
    bool rdeSessionRevoke(const QString& sessionId, int timeoutMs = 5000);
    QList<RdeSession> rdeListSessions(int timeoutMs = 5000);
    bool rdeShmSlots(uint32_t& capacity, uint32_t& active, QList<RdeShmSlot>& slotList, int timeoutMs = 5000);
    bool rdeAuditLog(uint32_t limit, bool& chainValid, uint32_t& policyBlockedTotal, QList<RdeAuditEvent>& events, int timeoutMs = 5000);
    QList<ShellProfile> listShellProfiles(int timeoutMs = 5000);
    bool isPolicyBlockedRpc(const MsgValue& req, int timeoutMs = 5000);

    static constexpr uint32_t kDefaultShmSlotPayloadCap =
        2U * 1024U * 1024U - 4096U - 64U; // 2,092,992 bytes (matches daemon SHM_SLOT_PAYLOAD_CAP)
    static_assert(kDefaultShmSlotPayloadCap == 2092992U, "SHM default slot cap mismatch");

    /// Attach to a sealed anonymous memfd arena received over SCM_RIGHTS. Takes ownership of
    /// `fd` unconditionally (closes it on any validation or attach failure) and closes any
    /// previously attached channel for this client deterministically on replacement.
    /// There is deliberately no name-based attach path.
    bool attachShmFd(int fd, std::size_t ringBytes = 4 * 1024 * 1024,
                     uint32_t reqOffset = 4096, uint32_t respOffset = 2 * 1024 * 1024,
                     uint32_t slotPayloadCap = kDefaultShmSlotPayloadCap, uint64_t nextSeq = 1,
                     const QString& macKeyHex = {}, bool slotChannel = false);
    [[nodiscard]] QString transportLabel() const;
    [[nodiscard]] const QString& lastError() const { return lastError_; }
    [[nodiscard]] const QString& connectedSocketPath() const { return socketPath_; }
    [[nodiscard]] uint64_t lastKernelNs() const { return lastKernelNs_; }
    [[nodiscard]] double lastKernelUs() const { return static_cast<double>(lastKernelNs_) / 1000.0; }
    [[nodiscard]] uint64_t lastRttNs() const { return lastRttNs_; }
    [[nodiscard]] double lastRttUs() const { return static_cast<double>(lastRttNs_) / 1000.0; }
    [[nodiscard]] uint64_t pingP50RttUs() const;
    [[nodiscard]] uint64_t pingP50KernelUs() const;
    [[nodiscard]] uint64_t lastPingRttUs() const { return lastPingRttNs_ / 1000ULL; }
    [[nodiscard]] std::size_t pingSampleCount() const { return pingRingCount_; }
    void clearPingHistory();

    // Agent-agnostic provider registry & encrypted credential vault
    [[nodiscard]] AgentProvidersResult agentProvidersList(int timeoutMs = 5000);
    [[nodiscard]] VaultStatusResult agentVaultStatus(int timeoutMs = 5000);
    [[nodiscard]] VaultStatusResult agentVaultUnlock(const QString& passphrase, int timeoutMs = 120000);
    [[nodiscard]] VaultStatusResult agentVaultLock(int timeoutMs = 5000);
    [[nodiscard]] AgentProviderMutationResult agentProviderSetCredential(
        const QString& providerId,
        const QString& secret,
        const QString& headerName = {},
        const QString& label = QStringLiteral("default"),
        int timeoutMs = 5000);
    [[nodiscard]] AgentProviderMutationResult agentProviderClearCredential(
        const QString& providerId,
        int timeoutMs = 5000);
    [[nodiscard]] ProviderCredential agentProviderGetCredential(
        const QString& providerId,
        int timeoutMs = 5000);

    // M1-M5 RPCs
    [[nodiscard]] PingResult ping(int timeoutMs = 3000);
    [[nodiscard]] OpenBufferResult openBuffer(
        const QString& path,
        int timeoutMs = 5000,
        bool allowExternal = false);
    bool setWorkspaceRootOnKernel(const QString& workspaceRoot, int timeoutMs = 3000);
    bool reindexCancel(const QString& workspaceRoot = {}, int timeoutMs = 2000);

    // Non-blocking QThread async RPC dispatcher (bounded queue, deadlines, cancellation)
    /// Maximum queued async requests per worker lane (general and fast). Enqueueing
    /// beyond this bound fails immediately (asynchronously) with "BUSY_BACKPRESSURE".
    static constexpr std::size_t kMaxPendingAsyncRpc = 64;
    /// Enqueue one async RPC. Callbacks are always delivered on the main thread via a
    /// queued invocation and only while `receiver` is alive (QPointer/destroyed guard).
    /// Exactly one completion callback is issued per enqueued task: a network result,
    /// "BUSY_BACKPRESSURE" if the queue bound is hit, a deadline error, or "CANCELLED"
    /// when cancelAllAsyncRpc()/disconnectFromKernel() supersedes the task's generation.
    uint64_t enqueueAsyncRpc(
        const MsgValue& request,
        int timeoutMs,
        std::shared_ptr<std::atomic<bool>> cancelFlag,
        QObject* receiver,
        std::function<void(std::optional<MsgValue>, QString)> callback);
    /// Dedicated low-latency async lane for interactive PTY I/O (job_read /
    /// job_write / job_resize). It runs on its own worker thread + UDS
    /// connection so long bulk RPCs (workspace graph indexing, diagnostics)
    /// on the general async lane can never starve or block terminal output
    /// and keystrokes. Shares the same bounded-queue, cancellation, and
    /// generation-completion contract as enqueueAsyncRpc().
    uint64_t enqueueFastAsyncRpc(
        const MsgValue& request,
        int timeoutMs,
        std::shared_ptr<std::atomic<bool>> cancelFlag,
        QObject* receiver,
        std::function<void(std::optional<MsgValue>, QString)> callback);
    /// Cancel every outstanding async RPC on both lanes. Queued tasks are drained
    /// and deliver an explicit "CANCELLED" completion asynchronously to their
    /// receiver (never dropped silently, never invoked synchronously); an in-flight
    /// task is flagged and observes the cancellation at the next poll slice before
    /// delivering "CANCELLED". Callbacks queued for delivery from a superseded
    /// connection generation are converted to "CANCELLED" rather than delivering a
    /// stale result. Receiver QPointer/alive guards are respected; destroyed
    /// receivers observe no callback. Does not block on worker threads, so it is
    /// deadlock-safe from disconnect/shutdown paths.
    /// Returns the number of outstanding tasks for which cancellation was requested
    /// (drained queued tasks plus any in-flight task newly flagged; an already
    /// flagged in-flight task is never counted twice by repeated calls).
    /// pendingAsyncRpcCount() counts queued tasks only (not an in-flight task) and
    /// is 0 immediately after this call returns when no concurrent enqueue occurs on
    /// another thread, while cancelled callbacks drain through the event loop.
    /// Call from the client's owning thread (the same serialization domain as enqueue).
    std::size_t cancelAllAsyncRpc();
    [[nodiscard]] std::size_t pendingAsyncRpcCount() const;
    [[nodiscard]] static PingResult parsePingResponse(const std::optional<MsgValue>& resp, const QString& err);
    [[nodiscard]] static IndexWorkspaceGraphResult parseIndexWorkspaceResponse(const std::optional<MsgValue>& resp, const QString& err);
    [[nodiscard]] static InlineDiagnosticsResult parseIntelDiagnosticsResponse(const std::optional<MsgValue>& resp, const QString& err);
    [[nodiscard]] static GitStatusResult parseGitStatusResponse(const std::optional<MsgValue>& resp, const QString& err);
    [[nodiscard]] ProximityResult queryProximity(const QString& path, uint32_t byteOffset, int timeoutMs = 5000);
    [[nodiscard]] PremiseResult validatePremise(const QString& patchText, int timeoutMs = 5000);
    [[nodiscard]] SearchCapabilitiesResult searchCapabilities(
        const QString& query,
        uint8_t maxTier = 2,
        uint32_t limit = 50,
        int timeoutMs = 5000);
    [[nodiscard]] ExecCapabilityResult execCapability(
        const QString& nameOrPath,
        const QStringList& args,
        const QString& cwd = {},
        const QString& confirmToken = {},
        int timeoutMs = 30000);

    // Explicit workspace store provisioning (MDE policy, VCS anchors, sealed stores)
    [[nodiscard]] WorkspaceProvisionResult provisionWorkspace(
        const QString& workspaceRoot,
        int timeoutMs = 60000);

    // M6 WrightVCS Core & Bridge (9 RPCs)
    [[nodiscard]] VcsInitResult vcsInit(const QString& repoRoot, int timeoutMs = 10000);
    [[nodiscard]] VcsSnapshotResult vcsSnapshot(
        const QString& repoRoot,
        const QString& note = QStringLiteral("snapshot"),
        int timeoutMs = 30000);
    [[nodiscard]] VcsDiffResult vcsDiff(
        const QString& repoRoot,
        const QString& fromOp = {},
        const QString& toOp = {},
        int timeoutMs = 15000);
    [[nodiscard]] VcsCommitResult vcsCommit(
        const QString& repoRoot,
        const QString& message = QStringLiteral("commit"),
        int timeoutMs = 30000);
    [[nodiscard]] VcsLogResult vcsLog(const QString& repoRoot, uint32_t limit = 50, int timeoutMs = 10000);
    [[nodiscard]] VcsRestoreResult vcsRestore(
        const QString& repoRoot,
        const QString& targetOp,
        int timeoutMs = 30000);
    [[nodiscard]] VcsMergeResult vcsMerge(
        const QString& repoRoot,
        const QString& baseOp,
        const QString& oursOp,
        const QString& theirsOp,
        const QString& message = QStringLiteral("merge"),
        int timeoutMs = 30000);
    [[nodiscard]] VcsGitExportResult vcsGitExport(
        const QString& repoRoot,
        const QString& gitDir,
        const QString& branch = QStringLiteral("main"),
        int timeoutMs = 30000);
    [[nodiscard]] VcsGitImportResult vcsGitImport(
        const QString& repoRoot,
        const QString& gitDir,
        const QString& branch = QStringLiteral("main"),
        int timeoutMs = 30000);

    // M7 Workspace Storage & Verified Transactions (2 RPCs)
    [[nodiscard]] WatchWorkspaceResult watchWorkspace(const QString& workspaceRoot, int timeoutMs = 10000);
    [[nodiscard]] VerifiedTransactionResult applyVerifiedTransaction(
        const QString& repoRoot,
        const std::vector<TransactionFileWrite>& files,
        const QString& message = QStringLiteral("verified transaction"),
        bool autoSnapshot = false,
        int timeoutMs = 30000);

    // M8 Cross-File Semantic Graph, Structural AST Premise & Attestation (5 RPCs)
    [[nodiscard]] IndexWorkspaceGraphResult indexWorkspaceGraph(
        const QString& workspaceRoot,
        int timeoutMs = 30000);
    [[nodiscard]] NhopProximityResult queryNhopProximity(
        const QString& workspaceRoot,
        const QString& path,
        uint32_t byteOffset,
        uint32_t maxHops = 2,
        int timeoutMs = 15000);
    [[nodiscard]] FindReferencesResult findReferences(
        const QString& workspaceRoot,
        const QString& symbolName,
        int timeoutMs = 15000);
    [[nodiscard]] PremiseAstResult validatePremiseAst(
        const QString& path,
        const QString& beforeContent,
        const QString& afterContent,
        const QStringList& tsQueries = {},
        int timeoutMs = 15000);
    [[nodiscard]] VerifyAndAttestResult verifyAndAttest(
        const QString& repoRoot,
        const QString& checkTool,
        const QStringList& checkArgs,
        const QString& message = QStringLiteral("verified commit"),
        int timeoutMs = 30000);

    // M9 Async Job Supervisor, POSIX PTY & Structured Diagnostics (7 RPCs)
    [[nodiscard]] JobSpawnResult jobSpawn(
        const QString& nameOrPath,
        const QStringList& args,
        const QString& cwd = {},
        bool usePty = false,
        uint16_t cols = 80,
        uint16_t rows = 24,
        const QString& confirmToken = {},
        std::optional<uint64_t> timeoutMsArg = std::nullopt,
        int rpcTimeoutMs = 10000);
    [[nodiscard]] JobReadResult jobRead(
        uint64_t jobId,
        uint64_t sinceOffset = 0,
        uint32_t maxBytes = 65536,
        int timeoutMs = 5000);
    [[nodiscard]] JobWriteResult jobWrite(
        uint64_t jobId,
        const QByteArray& data,
        int timeoutMs = 5000);
    [[nodiscard]] JobResizeResult jobResize(
        uint64_t jobId,
        uint16_t cols,
        uint16_t rows,
        int timeoutMs = 5000);
    [[nodiscard]] JobCancelResult jobCancel(
        uint64_t jobId,
        bool force = false,
        int timeoutMs = 10000);
    [[nodiscard]] JobSpawnResult shellSpawn(
        const QString& cwd = {},
        uint16_t cols = 100,
        uint16_t rows = 28,
        int timeoutMs = 10000,
        const QString& shellProfile = {});
    [[nodiscard]] bool jobInterrupt(uint64_t jobId, int timeoutMs = 5000);
    [[nodiscard]] int subscribeJobWake(uint64_t jobId, int timeoutMs = 2000);
    [[nodiscard]] JobDiagnosticsResult jobDiagnostics(uint64_t jobId, int timeoutMs = 5000);
    [[nodiscard]] JobListResult jobList(int timeoutMs = 5000);

    // M11B ECC Self-Healing, Type-Enforcers & Probing Infrastructure (5 RPCs)
    [[nodiscard]] EccScrubResult eccScrub(
        const QString& repoRoot,
        bool heal = true,
        int timeoutMs = 30000);
    [[nodiscard]] EnforceTypesResult enforceTypes(
        const QString& workspaceRoot,
        bool runCompilerGate = false,
        int timeoutMs = 30000);
    [[nodiscard]] SystemProbeResult probeSystem(
        int64_t thermalCeilingMc = 88000,
        uint32_t checkBinariesLimit = 25,
        int timeoutMs = 10000);
    [[nodiscard]] JobProbeResult probeJob(uint64_t jobId, int timeoutMs = 5000);
    [[nodiscard]] AirgapProbeResult probeAirgap(
        const QString& nameOrPath,
        const QStringList& args,
        const QString& cwd = {},
        uint64_t timeoutMsArg = 5000,
        int rpcTimeoutMs = 15000);

    // M11C Deterministic Synthesis Engine & Seccomp BPF Plugin Host (3 RPCs)
    [[nodiscard]] QuarantinedPatchResult synthesizeTransform(
        const QString& targetPath,
        const QString& transformKind,
        const QString& workspaceRoot = {},
        const QString& symbolName = {},
        const QString& guardExpr = {},
        const QString& baseContent = {},
        const QString& candidateContent = {},
        int timeoutMs = 15000);
    [[nodiscard]] QuarantinedPatchResult synthesizeFfiShim(
        const QString& targetPath,
        const QString& cDeclaration,
        const QString& workspaceRoot = {},
        const QString& baseContent = {},
        int timeoutMs = 15000);
    [[nodiscard]] SynthesisPluginResult runSynthesisPlugin(
        const QString& pluginPath,
        const QStringList& args = {},
        const QString& workspaceRoot = {},
        const QString& targetPath = {},
        const QString& baseContent = {},
        bool allowAgents = false,
        uint64_t timeoutMsArg = 5000,
        int rpcTimeoutMs = 15000);

    // M18 Autonomous Synthesis DAG Pipeline & Sovereign NMI Bridge (12 RPCs)
    [[nodiscard]] PipelineRunResult pipelineStart(
        const QString& workspaceRoot,
        const QString& recipeId,
        const QString& goal = {},
        const QString& targetPath = {},
        bool allowAgents = false,
        bool useAgentPlugin = false,
        bool runAll = true,
        int timeoutMs = 30000);
    [[nodiscard]] PipelineRunResult pipelineStep(
        const QString& pipelineId,
        int timeoutMs = 30000);
    [[nodiscard]] PipelineRunResult pipelinePause(
        const QString& pipelineId,
        int timeoutMs = 10000);
    [[nodiscard]] PipelineRunResult pipelineKill(
        const QString& pipelineId,
        int timeoutMs = 10000);
    [[nodiscard]] PipelineRunResult pipelineStatus(
        const QString& pipelineId = {},
        int timeoutMs = 10000);
    [[nodiscard]] QuarantinedPatchBundleResult pipelineBundle(
        const QString& bundleId,
        int timeoutMs = 10000);
    [[nodiscard]] ApplyBundleResult applyPipelineBundle(
        const QString& workspaceRoot,
        const QString& bundleId,
        const QString& pipelineId = {},
        int timeoutMs = 30000);
    [[nodiscard]] bool discardPipelineBundle(
        const QString& bundleId,
        const QString& pipelineId = {},
        int timeoutMs = 10000);
    [[nodiscard]] AgentSessionState attachAgent(
        const QString& agentName = QStringLiteral("Konektika-NMI"),
        const QStringList& capabilities = {},
        bool allowAgents = false,
        int timeoutMs = 10000);
    [[nodiscard]] AgentSessionState detachAgent(
        const QString& sessionId = {},
        int timeoutMs = 10000);
    [[nodiscard]] QuarantinedPatchBundleResult submitAgentProposal(
        const QString& sessionId,
        const QString& workspaceRoot,
        const QString& goal,
        const std::vector<ProposalFileWrite>& patches,
        std::optional<bool> allowAgents = std::nullopt,
        int timeoutMs = 20000);
    [[nodiscard]] AgentSessionState agentStatus(int timeoutMs = 5000);

    // M19 Language-Agnostic Code Intelligence & Air-Gapped LSP Mux (6 RPCs)
    [[nodiscard]] CompletionResult intelComplete(
        const QString& workspaceRoot,
        const QString& filePath,
        const QString& content,
        uint32_t line,
        uint32_t col,
        const QString& prefix = {},
        bool useLsp = false,
        int timeoutMs = 5000);
    [[nodiscard]] HoverInfo intelHover(
        const QString& workspaceRoot,
        const QString& filePath,
        const QString& content,
        uint32_t line,
        uint32_t col,
        bool useLsp = false,
        int timeoutMs = 5000);
    [[nodiscard]] DefinitionResult intelDefinition(
        const QString& workspaceRoot,
        const QString& filePath,
        const QString& content,
        uint32_t line,
        uint32_t col,
        bool useLsp = false,
        int timeoutMs = 5000);
    [[nodiscard]] InlineDiagnosticsResult intelDiagnostics(
        const QString& filePath,
        const QString& content,
        const QString& baselineContent = {},
        bool useLsp = false,
        const QString& workspaceRoot = {},
        int timeoutMs = 8000);
    [[nodiscard]] QuickFixesResult intelQuickFixes(
        const QString& workspaceRoot,
        const QString& filePath,
        const QString& content,
        const QString& baselineContent,
        uint32_t line,
        int timeoutMs = 5000);
    [[nodiscard]] LspStatusResult lspStatus(int timeoutMs = 3000);

    // Free operator-selected Effort Profiles (Micro..Titan).
    [[nodiscard]] EffortStatusResult effortStatus(int timeoutMs = 3000);
    [[nodiscard]] EffortStatusResult effortSetProfile(
        const QString& profile,
        int timeoutMs = 10000);
    [[nodiscard]] WorkloadAllocateResult workloadAllocate(
        const QString& owner,
        const QString& cls,
        uint64_t bytes,
        uint32_t priority = 100,
        uint64_t leaseTimeoutMs = 5000,
        int timeoutMs = 15000);
    [[nodiscard]] WorkloadReleaseResult workloadRelease(
        const QString& leaseId,
        int timeoutMs = 5000);

    // M20 Native GDB/MI3 Debugger (6 RPCs)
    [[nodiscard]] DebugLaunchResult debugLaunch(
        const QString& workspaceRoot,
        const QString& binaryPath,
        const QStringList& args = {},
        const std::vector<std::pair<QString, uint32_t>>& breakpoints = {},
        int timeoutMs = 15000);
    [[nodiscard]] DebugBreakpointInfo debugSetBreakpoint(
        const QString& sessionId,
        const QString& file,
        uint32_t line,
        int timeoutMs = 8000);
    [[nodiscard]] bool debugRemoveBreakpoint(
        const QString& sessionId,
        const QString& bpId,
        int timeoutMs = 8000);
    [[nodiscard]] DebugStepResult debugCommand(
        const QString& sessionId,
        const QString& action,
        int timeoutMs = 10000);
    [[nodiscard]] DebugInspectResult debugInspect(
        const QString& sessionId,
        const QStringList& watchExprs = {},
        const QString& memAddr = {},
        uint32_t memLen = 64,
        int timeoutMs = 10000);
    [[nodiscard]] bool debugStop(const QString& sessionId, int timeoutMs = 8000);

    // M20 Offline Visual Git Workbench & Blame (12 RPCs)
    [[nodiscard]] GitStatusResult gitStatus(const QString& workspaceRoot, int timeoutMs = 8000);
    [[nodiscard]] GitDiffHunksResult gitDiffHunks(
        const QString& workspaceRoot,
        const QString& relPath,
        bool staged = false,
        int timeoutMs = 8000);
    [[nodiscard]] GitOpResult gitStageFile(const QString& workspaceRoot, const QString& relPath, int timeoutMs = 8000);
    [[nodiscard]] GitOpResult gitUnstageFile(const QString& workspaceRoot, const QString& relPath, int timeoutMs = 8000);
    [[nodiscard]] GitOpResult gitDiscardFile(const QString& workspaceRoot, const QString& relPath, int timeoutMs = 8000);
    [[nodiscard]] GitOpResult gitStageHunk(
        const QString& workspaceRoot,
        const QString& relPath,
        uint32_t hunkIndex,
        int timeoutMs = 8000);
    [[nodiscard]] GitOpResult gitUnstageHunk(
        const QString& workspaceRoot,
        const QString& relPath,
        uint32_t hunkIndex,
        int timeoutMs = 8000);
    [[nodiscard]] GitOpResult gitCommitVerified(
        const QString& workspaceRoot,
        const QString& message,
        int timeoutMs = 15000);
    [[nodiscard]] GitBranchesResult gitBranches(const QString& workspaceRoot, int timeoutMs = 8000);
    [[nodiscard]] GitOpResult gitCheckoutBranch(
        const QString& workspaceRoot,
        const QString& branch,
        bool create = false,
        int timeoutMs = 8000);
    [[nodiscard]] GitLogResult gitLogGraph(
        const QString& workspaceRoot,
        uint32_t limit = 50,
        int timeoutMs = 8000);
    [[nodiscard]] GitBlameResult gitBlame(
        const QString& workspaceRoot,
        const QString& relPath,
        int timeoutMs = 10000);

    // M20 Workspace Search & Quarantine Replace (2 RPCs)
    [[nodiscard]] WorkspaceSearchResult workspaceSearch(
        const QString& workspaceRoot,
        const QString& query,
        bool regex = false,
        bool caseSensitive = false,
        const QString& globFilter = {},
        int timeoutMs = 12000);
    [[nodiscard]] WorkspaceReplaceResult workspaceReplaceQuarantine(
        const QString& workspaceRoot,
        const QString& query,
        const QString& replacement,
        bool regex = false,
        bool caseSensitive = false,
        const QStringList& selectedFiles = {},
        int timeoutMs = 20000);

    // ---- M22 v2.2.0 System 1: Ring 0 Atomic Surface Registry ----
    struct SurfaceRecordInfo {
        QString surfaceId;
        QString kind;
        QString windowId;
        QString title;
        QString ownerActor;
        QString workspaceRoot;
        QString filePath;
        QString lspUri;
        uint64_t jobId{0};
        QString debugSessionId;
        QString rdeSessionId;
        QString state;
        uint64_t openedEpochMs{0};
    };
    struct SurfaceOpenResult {
        bool ok{false};
        QString surfaceId;
        SurfaceRecordInfo surface;
        QString error;
        uint64_t kernelUs{0};
    };
    struct SurfaceCloseResult {
        bool ok{false};
        QString surfaceId;
        QString state;
        uint64_t reapedJobs{0};
        uint64_t reapedDebug{0};
        uint64_t reapedSessions{0};
        bool lspClosed{false};
        QString error;
        uint64_t kernelUs{0};
    };
    struct SurfaceListResult {
        bool ok{false};
        std::vector<SurfaceRecordInfo> surfaces;
        QString error;
        uint64_t kernelUs{0};
    };

    [[nodiscard]] SurfaceOpenResult surfaceOpen(
        const QString& kind,
        const QString& windowId,
        const QString& title,
        const QString& workspaceRoot = {},
        const QString& filePath = {},
        uint64_t jobId = 0,
        const QString& debugSessionId = {},
        const QString& rdeSessionId = {},
        bool staging = false,
        int timeoutMs = 5000);
    [[nodiscard]] SurfaceOpenResult surfaceCommit(const QString& surfaceId, int timeoutMs = 5000);
    [[nodiscard]] SurfaceOpenResult surfaceBindResource(
        const QString& surfaceId,
        const QString& title = {},
        const QString& filePath = {},
        const QString& lspUri = {},
        std::optional<uint64_t> jobId = std::nullopt,
        const QString& debugSessionId = {},
        const QString& rdeSessionId = {},
        int timeoutMs = 5000);
    [[nodiscard]] SurfaceCloseResult surfaceClose(const QString& surfaceId, bool force = false, int timeoutMs = 5000);
    [[nodiscard]] SurfaceCloseResult surfaceKill(const QString& surfaceId, int timeoutMs = 5000);
    [[nodiscard]] SurfaceListResult surfaceList(bool includeClosed = false, int timeoutMs = 5000);

    // ---- M22 v2.2.0 System 2: Sovereign Transactional Workspace CRUD ----
    struct CrudCreateResult {
        bool ok{false};
        QString code;
        QString relPath;
        QString absPath;
        QString kind;
        QString blake3Hash;
        QString etag;
        uint64_t byteLen{0};
        std::vector<PremiseViolation> violations;
        QString error;
        uint64_t kernelUs{0};
    };
    struct CrudReadResult {
        bool ok{false};
        QString code;
        QString relPath;
        QString content;
        uint64_t byteLen{0};
        uint64_t fullByteLen{0};
        QString blake3Hash;
        QString etag;
        int64_t mtimeNs{0};
        bool truncatedReadOnly{false};
        QString error;
        uint64_t kernelUs{0};
    };
    struct CrudUpdateResult {
        bool ok{false};
        QString code;
        QString relPath;
        QString blake3Hash;
        QString etag;
        QString currentEtag;
        uint64_t byteLen{0};
        std::vector<PremiseViolation> violations;
        QString error;
        uint64_t kernelUs{0};
    };
    struct CrudRenameResult {
        bool ok{false};
        QString code;
        QString fromRel;
        QString toRel;
        QString error;
        uint64_t kernelUs{0};
    };
    struct CrudDeleteResult {
        bool ok{false};
        QString code;
        QString tombstoneId;
        QString originalRelPath;
        QString kind;
        QString blake3Hash;
        uint64_t byteLen{0};
        uint64_t deletedEpochMs{0};
        QString error;
        uint64_t kernelUs{0};
    };
    struct CrudRestoreResult {
        bool ok{false};
        QString code;
        QString tombstoneId;
        QString restoredRelPath;
        QString kind;
        QString blake3Hash;
        QString error;
        uint64_t kernelUs{0};
    };
    struct TrashEntryInfo {
        QString tombstoneId;
        QString originalRelPath;
        QString kind;
        QString blake3Hash;
        uint64_t byteLen{0};
        uint64_t deletedEpochMs{0};
        QString actorId;
    };
    struct CrudListTrashResult {
        bool ok{false};
        QString code;
        std::vector<TrashEntryInfo> entries;
        QString error;
        uint64_t kernelUs{0};
    };

    [[nodiscard]] CrudCreateResult crudCreate(
        const QString& workspaceRoot,
        const QString& relPath,
        const QString& kind = QStringLiteral("file"),
        const QString& content = {},
        bool overwrite = false,
        int timeoutMs = 10000);
    [[nodiscard]] CrudReadResult crudRead(
        const QString& workspaceRoot,
        const QString& relPath,
        uint64_t offset = 0,
        uint32_t maxBytes = 0,
        int timeoutMs = 8000);
    [[nodiscard]] CrudUpdateResult crudUpdate(
        const QString& workspaceRoot,
        const QString& relPath,
        const QString& content,
        const QString& expectedEtag = {},
        bool runPremise = true,
        int timeoutMs = 15000);
    [[nodiscard]] CrudRenameResult crudRename(
        const QString& workspaceRoot,
        const QString& fromRel,
        const QString& toRel,
        bool overwrite = false,
        int timeoutMs = 10000);
    [[nodiscard]] CrudDeleteResult crudDelete(
        const QString& workspaceRoot,
        const QString& relPath,
        bool recursive = false,
        int timeoutMs = 10000);
    [[nodiscard]] CrudRestoreResult crudRestore(
        const QString& workspaceRoot,
        const QString& tombstoneId,
        int timeoutMs = 10000);
    [[nodiscard]] CrudListTrashResult crudListTrash(
        const QString& workspaceRoot,
        int timeoutMs = 8000);

    // ---- M22 v2.2.0 System 3: Air-Gapped CI/CD DAG & Local CD Engine ----
    struct CiStageSpecInfo {
        QString id;
        QString name;
        QString phase;
        QStringList dependsOn;
        QString command;
        QStringList args;
        uint64_t timeoutSecs{120};
        bool allowNetwork{false};
        QStringList artifacts;
    };
    struct CiSpecResult {
        bool ok{false};
        QString code;
        QString name;
        QString version;
        QString defaultDeployDir;
        QString specSource;
        QString dagHash;
        QStringList topoOrder;
        std::vector<CiStageSpecInfo> stages;
        QString error;
        uint64_t kernelUs{0};
    };
    struct CiStageResultInfo {
        QString stageId;
        QString name;
        QString phase;
        QStringList dependsOn;
        QString status;
        uint64_t jobId{0};
        std::optional<int64_t> exitCode;
        uint64_t durationMs{0};
        QString log;
        QString error;
    };
    struct CiArtifactInfo {
        QString relPath;
        QString blake3Hash;
        uint64_t byteLen{0};
    };
    struct CiRunStatusResult {
        bool ok{false};
        QString code;
        QString runId;
        QString workspaceRoot;
        QString specName;
        QString specSource;
        QString dagHash;
        QString gitHead;
        QString actorId;
        bool deployEnabled{false};
        QString status;
        bool premisePassed{false};
        QString bundleHash;
        QString provenancePath;
        QString releaseId;
        uint64_t thermalCap{2};
        QString thermalTempC;
        uint64_t startedEpochMs{0};
        uint64_t completedEpochMs{0};
        std::vector<CiStageResultInfo> stages;
        std::vector<CiArtifactInfo> artifacts;
        QString error;
        uint64_t kernelUs{0};
    };
    struct CiRunSummaryInfo {
        QString runId;
        QString workspaceRoot;
        QString specName;
        QString status;
        bool premisePassed{false};
        QString gitHead;
        uint64_t artifactsCount{0};
        QString bundleHash;
        QString releaseId;
        uint64_t startedEpochMs{0};
        uint64_t completedEpochMs{0};
    };
    struct CiListRunsResult {
        bool ok{false};
        QString code;
        std::vector<CiRunSummaryInfo> runs;
        QString error;
        uint64_t kernelUs{0};
    };
    struct CiReleaseInfo {
        QString releaseId;
        QString workspaceRoot;
        QString runId;
        QString status;
        QString bundleHash;
        QString provenancePath;
        uint64_t artifactsCount{0};
        QString actorId;
        uint64_t createdEpochMs{0};
    };
    struct CiListReleasesResult {
        bool ok{false};
        QString code;
        std::vector<CiReleaseInfo> releases;
        QString error;
        uint64_t kernelUs{0};
    };
    struct CiCancelResult {
        bool ok{false};
        QString code;
        QString runId;
        QString status;
        uint64_t killedJobs{0};
        QString error;
        uint64_t kernelUs{0};
    };
    struct CiRollbackResult {
        bool ok{false};
        QString code;
        QString releaseId;
        QString currentTarget;
        QString bundleHash;
        uint64_t verifiedArtifacts{0};
        QString error;
        uint64_t kernelUs{0};
    };

    [[nodiscard]] CiSpecResult cicdLoadSpec(
        const QString& workspaceRoot,
        const QString& specRel = {},
        int timeoutMs = 8000);
    [[nodiscard]] CiRunStatusResult cicdRunStart(
        const QString& workspaceRoot,
        const QString& specRel = {},
        bool deploy = false,
        int timeoutMs = 15000);
    [[nodiscard]] CiRunStatusResult cicdRunStatus(
        const QString& runId,
        int timeoutMs = 5000);
    [[nodiscard]] CiListRunsResult cicdListRuns(
        const QString& workspaceRoot,
        uint32_t limit = 50,
        int timeoutMs = 8000);
    [[nodiscard]] CiListReleasesResult cicdListReleases(
        const QString& workspaceRoot,
        int timeoutMs = 8000);
    [[nodiscard]] CiCancelResult cicdCancel(const QString& runId, int timeoutMs = 8000);
    [[nodiscard]] CiCancelResult cicdKill(const QString& runId, int timeoutMs = 8000);
    [[nodiscard]] CiRollbackResult cicdRollback(
        const QString& workspaceRoot,
        const QString& releaseId,
        int timeoutMs = 15000);

    // ---- M23 v2.3.0: Vertical Control Bus, Hardware Leases, Swarm Overlays & Ring 1 ----
    struct BusEnvelopeInfo {
        uint64_t busSeq{0};
        uint64_t monoNs{0};
        QString topic;
        QString actorId;
        QString summary;
    };
    struct BusPollResult {
        bool ok{false};
        uint64_t latestSeq{0};
        uint64_t oldestSeq{0};
        uint64_t droppedEvents{0};
        uint64_t activeSubscribers{0};
        std::vector<BusEnvelopeInfo> events;
        QString error;
        uint64_t kernelUs{0};
    };
    struct ResourceLeaseInfo {
        uint64_t leaseId{0};
        QString actorId;
        QString lane;
        uint32_t cpuSlots{0};
        uint64_t memBudgetBytes{0};
        uint64_t ioBudgetBytes{0};
        uint64_t acquiredMonoNs{0};
        uint64_t deadlineMonoNs{0};
        bool thermalClamped{false};
    };
    struct ResourceLeasesResult {
        bool ok{false};
        uint32_t maxComputeSlots{2};
        uint32_t activeComputeSlots{0};
        QString thermalTempC;
        int64_t thermalTempMilliC{0};
        bool thermalClamped{false};
        bool ring1Allowed{true};
        uint64_t memAvailKib{0};
        uint64_t backpressureTotal{0};
        uint64_t deadlineExceededTotal{0};
        uint64_t thermalYieldsTotal{0};
        std::vector<ResourceLeaseInfo> activeLeases;
        QString error;
        uint64_t kernelUs{0};
    };
    struct Ring1WarmedInfo {
        QString relPath;
        QString lang;
        QString blake3Hash;
        uint64_t symbolCount{0};
        uint64_t warmedEpochMs{0};
    };
    struct Ring1AlertInfo {
        QString actorId;
        QString reason;
        uint64_t burstCount{0};
        QString containmentAction;
        uint64_t epochMs{0};
    };
    struct Ring1StatusResult {
        bool ok{false};
        QString state;
        QString isolationMode;
        uint32_t workerPid{0};
        uint64_t workerRespawns{0};
        bool seccompEnforced{false};
        uint64_t eventsProcessed{0};
        uint64_t cacheWarmedTotal{0};
        uint64_t cacheEntries{0};
        uint64_t anomalyAlertsTotal{0};
        uint64_t thermalYields{0};
        uint64_t isolatedPanics{0};
        uint64_t lastLatencyUs{0};
        bool recovered{false};
        QString optimizerRegime;
        QString thermalSlopeCPerS;
        QString predictedTempC;
        uint64_t schedulesComputed{0};
        uint64_t predictiveThrottlesTotal{0};
        std::vector<Ring1WarmedInfo> recentWarmed;
        std::vector<Ring1AlertInfo> recentAlerts;
        QString error;
        uint64_t kernelUs{0};
    };
    struct OverlayOpenResult {
        bool ok{false};
        QString code;
        QString overlayId;
        QString workspaceRoot;
        QString actorId;
        QString baseOpHash;
        QString state;
        QString error;
        uint64_t kernelUs{0};
    };
    struct OverlayPutResult {
        bool ok{false};
        QString code;
        QString overlayId;
        QString relPath;
        QString blake3Hash;
        uint64_t byteLen{0};
        bool premiseOk{false};
        QString error;
        uint64_t kernelUs{0};
    };
    struct OverlaySummaryInfo {
        QString overlayId;
        QString workspaceRoot;
        QString actorId;
        QString baseOpHash;
        QString state;
        uint64_t fileCount{0};
        uint64_t createdEpochMs{0};
    };
    struct OverlayListResult {
        bool ok{false};
        std::vector<OverlaySummaryInfo> overlays;
        QString error;
        uint64_t kernelUs{0};
    };
    struct SemanticConflictInfo {
        QString file;
        QString symbolName;
        QStringList conflictingActors;
        QString reason;
        QString baseHash;
    };
    struct MergedOverlayFileInfo {
        QString relPath;
        QString blake3Hash;
        uint64_t byteLen{0};
        uint64_t autoMergedSymbols{0};
    };
    struct OverlayMergeResult {
        bool ok{false};
        QString code;
        bool dryRun{true};
        bool applied{false};
        QString transactionId;
        QString opHash;
        QString astMerkleRoot;
        QStringList contributingActors;
        uint64_t autoMergedSymbols{0};
        std::vector<MergedOverlayFileInfo> mergedFiles;
        std::vector<SemanticConflictInfo> conflicts;
        QString error;
        uint64_t kernelUs{0};
    };

    [[nodiscard]] int subscribeBusWake(
        uint64_t& subIdOut,
        uint64_t& latestSeqOut,
        const QStringList& topics = {},
        int timeoutMs = 1500);
    [[nodiscard]] bool busUnsubscribe(uint64_t subId, int timeoutMs = 2000);
    [[nodiscard]] BusPollResult busPollEvents(
        uint64_t sinceSeq = 0,
        uint32_t limit = 64,
        const QStringList& topics = {},
        uint64_t subId = 0,
        int timeoutMs = 3000);
    [[nodiscard]] uint64_t busPublishEditorFocus(
        const QString& workspaceRoot,
        const QString& relPath,
        int timeoutMs = 2000);
    [[nodiscard]] ResourceLeasesResult rdeResourceLeases(int timeoutMs = 3000);
    [[nodiscard]] Ring1StatusResult rdeRing1Status(int timeoutMs = 3000);
    [[nodiscard]] Ring1StatusResult ring1InjectTestPanic(int timeoutMs = 3000);
    [[nodiscard]] OverlayOpenResult vcsOverlayOpen(
        const QString& workspaceRoot,
        const QString& actorId = {},
        const QString& baseOpHash = {},
        int timeoutMs = 5000);
    [[nodiscard]] OverlayPutResult vcsOverlayPut(
        const QString& overlayId,
        const QString& relPath,
        const QString& content,
        int timeoutMs = 8000);
    [[nodiscard]] OverlayListResult vcsOverlayList(
        const QString& workspaceRoot = {},
        int timeoutMs = 5000);
    [[nodiscard]] bool vcsOverlayDiscard(
        const QString& overlayId,
        QString& errOut,
        int timeoutMs = 5000);
    [[nodiscard]] OverlayMergeResult vcsOverlayMergeNway(
        const QString& workspaceRoot,
        const QStringList& overlayIds,
        bool apply = false,
        const QString& commitMessage = {},
        int timeoutMs = 20000);

    // ---- M24 v2.4.0: Ring 1 dT/dt Optimizer, M-of-N Quorum Quarantine & SwarmPipeline DAG ----
    struct OptimizerTaskHint {
        QString taskId;
        uint64_t estimatedCostMs{100};
        uint32_t thermalWeight{2};
        uint32_t criticalPathDepth{1};
    };
    struct OptimizerPlanResult {
        bool ok{false};
        QString regime;
        QString tempC;
        QString thermalSlopeCPerS;
        QString predictedTempC;
        uint32_t recommendedConcurrency{1};
        QStringList orderedTaskIds;
        uint64_t schedulesComputed{0};
        uint64_t predictiveThrottlesTotal{0};
        QString error;
        uint64_t kernelUs{0};
    };
    struct QuorumAttestationInfo {
        uint64_t seq{0};
        QString actorId;
        QString role;
        uint32_t tier{0};
        QString decision;
        QString reason;
        uint64_t epochMs{0};
        QString attestationHash;
    };
    struct QuorumProposalResult {
        bool ok{false};
        QString code;
        QString proposalId;
        QString workspaceRoot;
        QString kind;
        QString proposerActorId;
        QString summary;
        QStringList overlayIds;
        QString releaseRunId;
        QString payloadBlake3;
        uint32_t requiredM{1};
        uint32_t eligibleN{1};
        uint32_t approvals{0};
        bool requireHumanSigner{true};
        bool humanSigned{false};
        bool premiseVerified{false};
        bool chainValid{false};
        QString state;
        uint64_t deadlineEpochMs{0};
        uint64_t createdEpochMs{0};
        QString commitTxHash;
        bool committed{false};
        QStringList signers;
        QStringList writtenFiles;
        std::vector<QuorumAttestationInfo> attestations;
        QString error;
        uint64_t kernelUs{0};
    };
    struct QuorumListResult {
        bool ok{false};
        std::vector<QuorumProposalResult> proposals;
        QString error;
        uint64_t kernelUs{0};
    };
    struct SwarmTaskSpecInput {
        QString taskId;
        QString name;
        QString actorId;
        QString role{QStringLiteral("NmiWorker")};
        QString kind; // OverlayEdit | VerifyPremise | ShellStage | MergeQuorum
        QString relPath;
        QString content;
        QStringList relPaths;
        QString command;
        QStringList args;
        uint64_t timeoutMs{15000};
        uint32_t requiredM{2};
        uint32_t eligibleN{2};
        bool requireHumanSigner{true};
        QString summary;
        QStringList dependsOn;
        uint64_t estimatedCostMs{100};
        uint32_t thermalWeight{2};
        uint32_t maxRetries{0};
    };
    struct SwarmTaskRecordInfo {
        QString taskId;
        QString name;
        QString actorId;
        QStringList dependsOn;
        QString role;
        QString kind;
        uint32_t thermalWeight{2};
        QString state;
        uint32_t attempts{0};
        QString overlayId;
        QString quorumProposalId;
        QString detail;
        uint64_t durationMs{0};
    };
    struct SwarmPipelineRunResult {
        bool ok{false};
        QString code;
        QString runId;
        QString workspaceRoot;
        QString name;
        QString callerActor;
        QString status;
        QString optimizerRegime;
        uint32_t effectiveConcurrency{1};
        QStringList dispatchOrder;
        QString quorumProposalId;
        QStringList containedActors;
        uint64_t revokedSessionsTotal{0};
        uint64_t createdEpochMs{0};
        uint64_t finishedEpochMs{0};
        std::vector<SwarmTaskRecordInfo> tasks;
        QString error;
        uint64_t kernelUs{0};
    };
    struct SwarmPipelineListResult {
        bool ok{false};
        std::vector<SwarmPipelineRunResult> runs;
        QString error;
        uint64_t kernelUs{0};
    };

    [[nodiscard]] OptimizerPlanResult rdeOptimizerPlan(
        const std::vector<OptimizerTaskHint>& tasks = {},
        int timeoutMs = 3000);
    [[nodiscard]] QuorumProposalResult quorumPropose(
        const QString& workspaceRoot,
        const QString& kind,
        const QStringList& overlayIds,
        uint32_t requiredM,
        uint32_t eligibleN,
        bool requireHumanSigner,
        const QString& summary,
        const QString& releaseRunId = {},
        int timeoutMs = 15000);
    [[nodiscard]] QuorumProposalResult quorumAttest(
        const QString& proposalId,
        const QString& decision,
        const QString& reason = {},
        int timeoutMs = 5000);
    [[nodiscard]] QuorumProposalResult quorumCommit(
        const QString& proposalId,
        const QString& commitMessage = {},
        int timeoutMs = 20000);
    [[nodiscard]] QuorumListResult quorumList(
        const QString& workspaceRoot = {},
        int timeoutMs = 5000);
    [[nodiscard]] QuorumProposalResult quorumGet(
        const QString& proposalId,
        int timeoutMs = 5000);
    [[nodiscard]] SwarmPipelineRunResult swarmPipelineRun(
        const QString& workspaceRoot,
        const QString& name,
        const std::vector<SwarmTaskSpecInput>& tasks,
        bool asyncMode = false,
        int timeoutMs = 30000);
    [[nodiscard]] SwarmPipelineRunResult swarmPipelineStatus(
        const QString& runId,
        int timeoutMs = 5000);
    [[nodiscard]] SwarmPipelineListResult swarmPipelineList(
        const QString& workspaceRoot = {},
        int timeoutMs = 5000);
    [[nodiscard]] bool swarmPipelineCancel(
        const QString& runId,
        QString& errOut,
        int timeoutMs = 5000);

    // ---- Wave 1 + M25-M28: Ring 1 Process Isolation, Maia IR, Modalities, Sync, Replay, OSS & Full MDE ----
    struct Ring1SeccompProbeResult {
        bool ok{false};
        bool allEperm{false};
        int64_t afInetErrno{-1};
        int64_t afUnixErrno{-1};
        int64_t x32Errno{-1};
        int64_t unlinkatErrno{-1};
        QString error;
    };
    struct Ring1RespawnResult {
        bool ok{false};
        uint32_t oldPid{0};
        uint32_t newPid{0};
        uint64_t workerRespawns{0};
        QString error;
    };
    struct MaiaViolationInfo {
        QString code;
        QString severity;
        QString fromNode;
        QString toNode;
        QString detail;
        QString repairHint;
    };
    struct MaiaVerifyResult {
        bool ok{false};
        uint64_t nodeCount{0};
        uint64_t edgeCount{0};
        QString anchorMac;
        std::vector<MaiaViolationInfo> violations;
        QString error;
    };
    struct ModalityProfileInfo {
        QString modality;
        QString displayName;
        QString description;
        QStringList complianceTags;
        QStringList recommendedSurfaces;
        QString maxThermalC;
        bool requireHumanQuorum{true};
        bool requireAirgap{true};
    };
    struct ModalityStatusResult {
        bool ok{false};
        ModalityProfileInfo active;
        QString error;
    };
    struct SyncStatusResult {
        bool ok{false};
        QString state;
        uint64_t peerCount{0};
        uint64_t outboxPending{0};
        uint64_t inboxApplied{0};
        uint64_t rejectedRawLeaks{0};
        QString anchorMac;
        QString error;
    };
    struct FlightRunsResult {
        bool ok{false};
        QStringList runIds;
        QString anchorMac;
        QString error;
    };
    struct HandoffBundleInfo {
        uint64_t seq{0};
        QString bundleId;
        QString targetSystem;
        QString modality;
        QString humanApproverId;
        QString flightRunId;
        QString complianceCertId;
        uint64_t artifactCount{0};
        QString bundleMac;
        QString pqAlg;
        QString pqPublicFingerprint;
    };
    struct SuperSystemSealResult {
        bool ok{false};
        uint64_t seq{0};
        QString bundleId;
        QString targetSystem;
        QString modality;
        QString flightRunId;
        QString complianceCertId;
        uint64_t artifactCount{0};
        QString bundleMac;
        QString pqAlg;
        QString pqRoot;
        QString pqPublicFingerprint;
        QString pqSignatureHex;
        QString pqPublicPem;
        QString error;
    };
    struct SuperSystemVerifyResult {
        bool ok{false};
        QString bundleId;
        bool verified{false};
        bool macValid{false};
        bool pqValid{false};
        QString pqAlg;
        QString pqPublicFingerprint;
        uint64_t artifactsChecked{0};
        QStringList driftedArtifacts;
        QString detail;
        QString error;
    };
    struct PqPostureResult {
        bool ok{false};
        bool backendVerified{false};
        QString signatureAlg;
        QString tlsProtocol;
        QString tlsHybridGroup;
        QStringList tlsCiphers;
        bool spkiPinning{false};
        bool zeroRttDisabled{false};
        QString publicFingerprint;
        QString publicPem;
        uint64_t receiptsSignedTotal{0};
        uint64_t auditSeq{0};
        QString auditHead;
        bool auditChainValid{false};
        bool ring1SeccompEnforced{false};
        bool cicdAirgapSeccomp{false};
        QString shmFrameMac;
        QString error;
    };
    struct PqReceiptResult {
        bool ok{false};
        uint64_t auditSeq{0};
        QString auditHead;
        QString alg;
        QString domain;
        QString root;
        QString signatureHex;
        QString publicFingerprint;
        QString publicPem;
        QString error;
    };
    struct PqVerifyResult {
        bool ok{false};
        bool valid{false};
        QString alg;
        QString domain;
        QString root;
        QString error;
    };
    struct CiReleaseVerifyResult {
        bool ok{false};
        QString releaseId;
        bool verified{false};
        bool blake3Valid{false};
        bool dbLedgerValid{false};
        bool pqValid{false};
        QString pqAlg;
        QString pqPublicFingerprint;
        QString bundleHash;
        uint64_t verifiedArtifacts{0};
        QString detail;
        QString error;
    };
    struct SyncTlsExchangeResult {
        bool ok{false};
        QString tlsClientPosture;
        QString tlsServerPosture;
        QString serverSpkiPin;
        QString clientSpkiPin;
        uint64_t deltasSent{0};
        uint64_t deltasApplied{0};
        QString pqAlg;
        QString pqDomain;
        QString pqRoot;
        QString pqSignatureHex;
        QString pqPublicFingerprint;
        QString pqPublicPem;
        QString error;
    };
    struct MdeSimpleResult {
        bool ok{false};
        QString id;
        QString state;
        QString mac;
        QString pqAlg;
        QString pqDomain;
        QString pqRoot;
        QString pqPublicFingerprint;
        QString pqSignatureHex;
        QString error;
    };
    struct MdePolicyEvalResult {
        bool ok{false};
        QString certId;
        bool passed{false};
        QStringList failedRules;
        bool killSwitchTripped{false};
        QString certificateMac;
        QString pqAlg;
        QString pqDomain;
        QString pqRoot;
        QString pqPublicFingerprint;
        QString pqSignatureHex;
        QString error;
    };
    struct SuperSystemListResult {
        bool ok{false};
        QString anchorMac;
        std::vector<HandoffBundleInfo> bundles;
        QString error;
    };
    struct MdeOrgInfo {
        QString orgId;
        QString displayName;
        QString trustDomain;
        QString keyFingerprint;
        uint32_t maxTier{0};
        bool suspended{false};
    };
    struct MdeProvenanceInfo {
        QString recordId;
        QString artifactName;
        QString originOrgId;
        uint32_t requiredOrgQuorum{1};
        uint32_t attestationCount{0};
        QString state;
        QString sbomBlake3;
    };
    struct MdeFederationListResult {
        bool ok{false};
        QString anchorMac;
        std::vector<MdeOrgInfo> orgs;
        std::vector<MdeProvenanceInfo> records;
        QString error;
    };
    struct MdeTwinNodeInfo {
        QString nodeId;
        QString orgId;
        QString kind;
        QString label;
        QString capacityPerDay;
        QString inventoryUnits;
    };
    struct MdeTwinCorridorInfo {
        QString corridorId;
        QString fromNode;
        QString toNode;
        uint32_t leadTimeDays{0};
    };
    struct MdeTwinListResult {
        bool ok{false};
        QString anchorMac;
        std::vector<MdeTwinNodeInfo> nodes;
        std::vector<MdeTwinCorridorInfo> corridors;
        QString error;
    };
    struct MdeTwinImpactInfo {
        QString nodeId;
        QString orgId;
        uint32_t hopDistance{0};
        QString deficitUnits;
        uint32_t daysStockout{0};
        bool toleranceBreached{false};
        QString estimatedCostUsd;
    };
    struct MdeTwinSimResult {
        bool ok{false};
        QString scenarioId;
        uint32_t horizonDays{30};
        QString totalDeficitUnits;
        QString totalCostImpactUsd;
        QString minServiceLevelPct;
        QString resilienceScore;
        uint64_t toleranceViolations{0};
        QString simulationBlake3;
        QString pqAlg;
        QString pqDomain;
        QString pqRoot;
        QString pqPublicFingerprint;
        QString pqSignatureHex;
        std::vector<MdeTwinImpactInfo> impacted;
        QString error;
    };
    struct MdePolicyCertInfo {
        QString certId;
        QString subjectId;
        QString framework;
        bool passed{false};
        QStringList failedRules;
        bool killSwitchTripped{false};
        QString certificateMac;
    };
    struct MdeSovereigntyResult {
        bool ok{false};
        bool killSwitchActive{false};
        QString trippedBy;
        QString reason;
        QString stateMac;
        QString error;
    };
    struct MdePolicyListResult {
        bool ok{false};
        QString anchorMac;
        uint64_t ruleCount{0};
        std::vector<MdePolicyCertInfo> certificates;
        QString error;
    };

    [[nodiscard]] Ring1SeccompProbeResult ring1ProbeSeccomp(int timeoutMs = 3000);
    [[nodiscard]] Ring1RespawnResult ring1KillRespawnTest(int timeoutMs = 5000);
    [[nodiscard]] MaiaVerifyResult maiaIrVerify(const QString& workspaceRoot, int timeoutMs = 5000);
    [[nodiscard]] ModalityStatusResult modalityStatus(const QString& workspaceRoot, int timeoutMs = 3000);
    [[nodiscard]] ModalityStatusResult modalitySwitch(
        const QString& workspaceRoot,
        const QString& targetModality,
        const QString& reason = {},
        int timeoutMs = 5000);
    [[nodiscard]] SyncStatusResult syncStatus(const QString& workspaceRoot, int timeoutMs = 3000);
    [[nodiscard]] SyncStatusResult syncSetState(
        const QString& workspaceRoot,
        const QString& state,
        int timeoutMs = 3000);
    [[nodiscard]] FlightRunsResult flightListRuns(const QString& workspaceRoot, int timeoutMs = 3000);
    [[nodiscard]] SuperSystemListResult superSystemList(const QString& workspaceRoot, int timeoutMs = 3000);
    [[nodiscard]] MdeFederationListResult mdeFederationList(const QString& workspaceRoot, int timeoutMs = 4000);
    [[nodiscard]] MdeTwinListResult mdeTwinList(const QString& workspaceRoot, int timeoutMs = 4000);
    [[nodiscard]] MdeTwinSimResult mdeTwinSimulate(
        const QString& workspaceRoot,
        const QString& scenarioId,
        uint32_t horizonDays,
        const QString& targetId,
        const QString& shockKind,
        const QString& severityFraction,
        uint32_t durationDays,
        int timeoutMs = 6000);
    [[nodiscard]] MdeSovereigntyResult mdePolicyStatus(const QString& workspaceRoot, int timeoutMs = 3000);
    [[nodiscard]] MdeSovereigntyResult mdePolicyKillSwitch(
        const QString& workspaceRoot,
        bool active,
        const QString& reason,
        int timeoutMs = 4000);
    [[nodiscard]] MdePolicyListResult mdePolicyList(const QString& workspaceRoot, int timeoutMs = 4000);
    [[nodiscard]] PqPostureResult pqPostureStatus(int timeoutMs = 3000);
    [[nodiscard]] PqReceiptResult pqSignAuditCheckpoint(int timeoutMs = 4000);
    [[nodiscard]] PqVerifyResult pqVerifyReceipt(
        const QString& alg,
        const QString& domain,
        const QString& root,
        const QString& signatureHex,
        const QString& publicPem = {},
        int timeoutMs = 3000);
    [[nodiscard]] CiReleaseVerifyResult cicdVerifyRelease(
        const QString& workspaceRoot,
        const QString& releaseId,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult syncRegisterPeer(
        const QString& workspaceRoot,
        const QString& peerId,
        const QString& orgId,
        const QString& keyFingerprint,
        const QStringList& allowedKinds,
        bool revoked = false,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult syncQueueDelta(
        const QString& workspaceRoot,
        const QString& peerId,
        const QString& kind,
        const QString& baseRootBlake3,
        const QString& targetRootBlake3,
        const QString& summaryJson = QStringLiteral("{}"),
        int timeoutMs = 4000);
    [[nodiscard]] SyncTlsExchangeResult syncMeshTlsExchange(
        const QString& sourceWorkspaceRoot,
        const QString& targetWorkspaceRoot,
        int timeoutMs = 15000);
    [[nodiscard]] MdeSimpleResult flightRecordEvent(
        const QString& workspaceRoot,
        const QString& runId,
        const QString& stage,
        const QString& inputBlake3,
        const QString& outputBlake3,
        int exitCode = 0,
        int timeoutMs = 4000);
    [[nodiscard]] SuperSystemSealResult superSystemSealHandoff(
        const QString& workspaceRoot,
        const QString& bundleId,
        const QString& targetSystem,
        const QString& quorumProposalId,
        const QString& policyDigest,
        const std::vector<std::pair<QString, QString>>& artifacts,
        const QString& flightRunId = {},
        const QString& complianceCertId = {},
        int timeoutMs = 6000);
    [[nodiscard]] SuperSystemVerifyResult superSystemVerifyHandoff(
        const QString& workspaceRoot,
        const QString& bundleId,
        int timeoutMs = 5000);
    [[nodiscard]] MdeSimpleResult mdeFederationEnrollOrg(
        const QString& workspaceRoot,
        const QString& orgId,
        const QString& displayName,
        const QString& trustDomain,
        const QString& keyFingerprint,
        uint32_t maxTier = 3,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult mdeFederationSuspendOrg(
        const QString& workspaceRoot,
        const QString& orgId,
        const QString& reason,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult mdeFederationPropose(
        const QString& workspaceRoot,
        const QString& recordId,
        const QString& artifactName,
        const QString& sbomBlake3,
        const QString& originOrgId,
        uint32_t requiredOrgQuorum = 1,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult mdeFederationAttest(
        const QString& workspaceRoot,
        const QString& recordId,
        const QString& orgId,
        bool approve,
        const QString& note = {},
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult mdeTwinUpsertNode(
        const QString& workspaceRoot,
        const QString& nodeId,
        const QString& orgId,
        const QString& kind,
        const QString& label,
        const QString& capacityPerDay,
        const QString& inventoryUnits,
        const QString& unitCostUsd,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult mdeTwinUpsertCorridor(
        const QString& workspaceRoot,
        const QString& corridorId,
        const QString& fromNode,
        const QString& toNode,
        uint32_t leadTimeDays,
        const QString& throughputPerDay,
        const QString& bomRatio,
        const QString& transportCostPerUnit,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult mdePolicyRegisterRule(
        const QString& workspaceRoot,
        const QString& ruleId,
        const QString& framework,
        const QString& domainModality,
        const QString& requirement,
        bool requiresHumanSignoff,
        bool requiresAirgap,
        uint32_t maxUnresolvedMaia,
        const QString& minResilienceScore,
        int timeoutMs = 4000);
    [[nodiscard]] MdePolicyEvalResult mdePolicyEvaluate(
        const QString& workspaceRoot,
        const QString& certId,
        const QString& framework,
        const QString& subjectId,
        const QString& quorumProposalId = {},
        const QString& federatedRecordId = {},
        int timeoutMs = 5000);

    // ---- M29 Daily-Driver Frontier: Sealed Artifact Plane, Policy-as-Data & Tools Inventory ----
    struct ArtifactSummaryInfo {
        QString artifactId;
        QString kind;
        QString title;
        QString sessionId;
        QString runId;
        uint64_t revision{0};
        QString approvalState;
        QString reviewedBy;
        QString contentBlake3;
        QString revisionMac;
        QString pqAlg;
        QString pqPublicFingerprint;
        uint64_t updatedEpochMs{0};
    };
    struct ArtifactRecordResult {
        bool ok{false};
        ArtifactSummaryInfo summary;
        QString contentMd;
        QString reviewNote;
        QString pqDomain;
        QString pqRoot;
        QString pqSignatureHex;
        QString error;
    };
    struct ArtifactListResult {
        bool ok{false};
        QString anchorMac;
        std::vector<ArtifactSummaryInfo> artifacts;
        QString error;
    };
    struct ArtifactVerifyResult {
        bool ok{false};
        QString artifactId;
        uint64_t revision{0};
        bool verified{false};
        bool macValid{false};
        bool pqValid{false};
        QString contentBlake3;
        QString pqAlg;
        QString pqPublicFingerprint;
        QString error;
    };
    struct PolicyTraceStepInfo {
        QString scope;
        QString ruleId;
        QString decision;
        QString detail;
    };
    struct PolicyResolveResult {
        bool ok{false};
        QString targetKind;
        QString target;
        QString decision;       // ALLOW | ASK_TIER3 | DENY
        QString winningScope;   // Ring0Invariant | GlobalPosture | WorkspaceOverride | CapabilityRegistry
        QString winningRuleId;
        QString reason;
        std::vector<PolicyTraceStepInfo> trace;
        QString error;
    };
    struct PolicyOverrideInfo {
        QString ruleId;
        QString targetKind;
        QString pattern;
        QString decision;
        QString reason;
        QString createdBy;
        uint64_t epochMs{0};
        QString entryMac;
    };
    struct PolicyPostureEntryInfo {
        QString category;
        QString targetKind;
        QString sampleTarget;
        QString decision;
        QString winningScope;
        QString reason;
    };
    struct PolicyPostureResult {
        bool ok{false};
        bool agentsEnabled{false};
        bool killSwitchActive{false};
        QString actorRole;
        uint32_t actorTier{0};
        QString anchorMac;
        std::vector<PolicyOverrideInfo> overrides;
        std::vector<PolicyPostureEntryInfo> entries;
        QString error;
    };
    struct ToolInventoryItemInfo {
        QString name;
        QString path;
        QString canonicalPath;
        uint32_t tier{0};
        QString tierLabel;
        QString sha256;
        bool shadowed{false};
        QString source;
        QString effectiveDecision;
        QString effectiveScope;
        QString effectiveReason;
    };
    struct ToolsInventoryResult {
        bool ok{false};
        uint64_t totalIndexed{0};
        std::vector<ToolInventoryItemInfo> tools;
        QString error;
    };

    [[nodiscard]] ArtifactRecordResult artifactUpsert(
        const QString& workspaceRoot,
        const QString& artifactId,
        const QString& kind,
        const QString& title,
        const QString& runId,
        const QString& contentMd,
        bool requestReview = false,
        int timeoutMs = 5000);
    [[nodiscard]] ArtifactRecordResult artifactGet(
        const QString& workspaceRoot,
        const QString& artifactId,
        int timeoutMs = 4000);
    [[nodiscard]] ArtifactListResult artifactList(
        const QString& workspaceRoot,
        const QString& kindFilter = {},
        const QString& stateFilter = {},
        int timeoutMs = 4000);
    [[nodiscard]] ArtifactRecordResult artifactReview(
        const QString& workspaceRoot,
        const QString& artifactId,
        uint64_t expectedRev,
        bool approve,
        const QString& note = {},
        int timeoutMs = 5000);
    [[nodiscard]] ArtifactVerifyResult artifactVerify(
        const QString& workspaceRoot,
        const QString& artifactId,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult artifactDelete(
        const QString& workspaceRoot,
        const QString& artifactId,
        int timeoutMs = 4000);
    [[nodiscard]] PolicyResolveResult policyMatrixResolve(
        const QString& workspaceRoot,
        const QString& targetKind,
        const QString& target,
        const QString& actorRole = {},
        int actorTier = -1,
        int timeoutMs = 3000);
    [[nodiscard]] PolicyPostureResult policyMatrixPosture(
        const QString& workspaceRoot,
        const QString& actorRole = {},
        int actorTier = -1,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult policyMatrixSetOverride(
        const QString& workspaceRoot,
        const QString& ruleId,
        const QString& targetKind,
        const QString& pattern,
        const QString& decision,
        const QString& reason,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult policyMatrixRemoveOverride(
        const QString& workspaceRoot,
        const QString& ruleId,
        int timeoutMs = 4000);
    [[nodiscard]] ToolsInventoryResult toolsInventorySearch(
        const QString& workspaceRoot,
        const QString& query = {},
        uint32_t maxTier = 3,
        uint32_t limit = 200,
        const QString& actorRole = {},
        int actorTier = -1,
        int timeoutMs = 4000);

    // ---- M30 Operational Super System/s (OSS v5.0) Control Plane ----
    struct OssTargetInfo {
        QString targetId;
        QString kind; // QemuX86BareMetal | AirGapSandbox | PolyArchProbe
        QString kernelElfPath;
        uint32_t activeSlot{0};
        bool rollbackTriggered{false};
        QString lastBundleId;
        QString lastStatus;
        uint32_t lastContainedCount{0};
        QString pqAlg;
        QString pqPublicFingerprint;
        uint64_t updatedEpochMs{0};
        QString entryMac;
    };
    struct OssTargetListResult {
        bool ok{false};
        QString anchorMac;
        std::vector<OssTargetInfo> targets;
        QString error;
    };
    struct OssDeployResult {
        bool ok{false};
        QString targetId;
        QString bundleId;
        int32_t qemuExitCode{-1};
        uint32_t activeSlot{0};
        bool rollbackTriggered{false};
        uint32_t activeTasks{0};
        uint32_t containedTasks{0};
        QString haltReason;
        QString pqAlg;
        QString pqRoot;
        QString pqPublicFingerprint;
        QString pqSignatureHex;
        QString wrosBlake3;
        std::vector<QString> telemetryLines;
        QString error;
    };
    struct OssSubstrateProbeInfo {
        QString name;
        QString endpoint;
        QString status; // ONLINE | OFFLINE | AIRGAP_BLOCKED
        uint64_t latencyUs{0};
        QString detail;
    };
    struct OssTelemetryBridgeResult {
        bool ok{false};
        bool airgapOffline{true};
        QString snapshotBlake3;
        uint64_t capturedEpochMs{0};
        std::vector<OssSubstrateProbeInfo> substrates;
        QString error;
    };

    // ---- M31 OSS v5.0: Natural Language Synthesis, Evolving Desktop, Kinematics & Sentinel ----
    struct OssNlsStepInfo {
        uint32_t stepIndex{0};
        QString clause;
        QString primitiveId;
        QString domain;
        uint32_t requiredTier{0};
        bool reversible{true};
        QString summary;
        QString targetArg;
        QString paramArg;
    };
    struct OssNlsPlanResult {
        bool ok{false};
        QString planId;
        QString rawSequence;
        QString normalizedSequence;
        QString compilerMode;
        uint32_t maxRequiredTier{0};
        bool requiresTier3Confirm{false};
        QString planBlake3;
        QString rationale;
        QStringList rejectedClauses;
        std::vector<OssNlsStepInfo> steps;
        QString error;
    };
    struct OssLayoutMorphInfo {
        bool valid{false};
        QString context;
        uint32_t leftPct{18};
        uint32_t centerPct{58};
        uint32_t rightPct{24};
        uint32_t bottomPct{28};
        QString primaryLeftPanel;
        QString primaryBottomPanel;
        QString primaryRightPanel;
        QString rationale;
        QStringList prewarmTargets;
    };
    struct OssNlsOutcomeInfo {
        uint32_t stepIndex{0};
        QString primitiveId;
        QString status;
        QString detail;
    };
    struct OssNlsExecuteResult {
        bool ok{false};
        QString code;
        QString planId;
        QString planBlake3;
        bool requiresTier3Confirm{false};
        std::vector<OssNlsOutcomeInfo> outcomes;
        QStringList uiActions;
        OssLayoutMorphInfo layoutMorph;
        QString error;
    };
    /// Closed-loop witnessed embodiment outcome report for `oss_konektika_report_outcome`.
    /// The UI reports only outcomes it directly observed (execution result or explicit
    /// operator rejection); provenance defaults to `witnessed` and source to `wright-mde`.
    struct OssKonektikaOutcomeReport {
        QString workspaceRoot;
        QString provenance{QStringLiteral("witnessed")};
        QString planBlake3;
        QString query;
        QString chosen;
        QString actualWinner;
        double reward{0.0};
        QString source{QStringLiteral("wright-mde")};
        QString planId;
        QString sequence;
        QString detail;
        bool allowLoopback{true};
    };
    struct OssKonektikaOutcomeResult {
        bool ok{false};
        bool accepted{false};
        bool recorded{false};
        bool airgapOffline{true};
        bool delivered{false};
        QString status;
        QString provenance;
        QString source;
        QString planBlake3;
        double reward{0.0};
        QString query;
        QString chosen;
        QString actualWinner;
        uint16_t httpStatus{0};
        QString endpoint;
        QString remoteReceiptId;
        QString responseExcerpt;
        uint64_t latencyUs{0};
        QString reportBlake3;
        uint64_t totalReports{0};
        QString error;
    };
    struct OssContextScoreInfo {
        QString context;
        uint32_t weightMilli{200};
        uint64_t observations{0};
        uint64_t accepts{0};
        uint64_t rejects{0};
    };
    struct OssOperatorModelResult {
        bool ok{false};
        QString dominantContext;
        uint32_t confidencePct{20};
        uint64_t totalObservations{0};
        uint64_t evolutionsApplied{0};
        uint64_t evolutionsReverted{0};
        QString anchorMac;
        std::vector<OssContextScoreInfo> scores;
        OssLayoutMorphInfo recommendedMorph;
        QStringList topTools;
        QStringList recentIntents;
        QString error;
    };
    struct OssEvolutionResult {
        bool ok{false};
        QString evolutionId;
        QString context;
        QString previousContext;
        bool reverted{false};
        QString entryMac;
        OssLayoutMorphInfo morph;
        QString error;
    };
    struct OssRebalanceResult {
        bool ok{false};
        int32_t thermalCMilli{0};
        uint32_t hostMemAvailPct{50};
        bool laneAProtected{true};
        uint32_t laneBMaxJobs{2};
        uint32_t indexerPacingMs{0};
        bool cacheTrimRecommended{false};
        QString posture;
        QString rationale;
        QString error;
    };
    struct OssAdaptFirmwareResult {
        bool ok{false};
        QString targetId;
        QString bundleId;
        uint32_t chosenSlot{0};
        uint32_t capMask{0};
        uint32_t dutyCyclePct{100};
        QString adaptationReason;
        QString haltReason;
        QString pqAlg;
        QString wrosBlake3;
        std::vector<QString> telemetryLines;
        QString error;
    };
    struct OssKinematicRecordInfo {
        QString execId;
        QString primitiveId;
        QString domain;
        QString actorId;
        bool reversible{true};
        QString rollbackToken;
        QString status;
        QString detail;
        uint64_t epochMs{0};
        QString entryMac;
    };
    struct OssKinematicLedgerResult {
        bool ok{false};
        QString anchorMac;
        uint64_t totalExecutions{0};
        std::vector<OssKinematicRecordInfo> records;
        QString error;
    };
    struct OssSentinelAlertInfo {
        QString severity;
        QString code;
        QString message;
        QString recommendedKinematic;
    };
    struct OssSentinelResult {
        bool ok{false};
        QString posture;
        uint32_t securityScore{100};
        uint32_t resourceEfficiencyScore{100};
        bool laneAProtected{true};
        uint32_t laneBConcurrencyCap{2};
        bool airgapOffline{true};
        uint32_t substrateOnlineCount{0};
        uint32_t substrateTotalCount{3};
        QString snapshotBlake3;
        uint64_t capturedEpochMs{0};
        std::vector<OssSentinelAlertInfo> alerts;
        QStringList activeMitigations;
        QString error;
    };

    [[nodiscard]] MdeSimpleResult ossTargetRegister(
        const QString& workspaceRoot,
        const QString& targetId,
        const QString& kind,
        const QString& kernelElfPath,
        int timeoutMs = 4000);
    [[nodiscard]] MdeSimpleResult ossTargetRemove(
        const QString& workspaceRoot,
        const QString& targetId,
        int timeoutMs = 4000);
    [[nodiscard]] OssTargetListResult ossTargetList(
        const QString& workspaceRoot,
        int timeoutMs = 4000);
    [[nodiscard]] OssDeployResult ossFleetDeployQemu(
        const QString& workspaceRoot,
        const QString& targetId,
        const QString& bundleId,
        const QString& payloadText,
        uint32_t slot = 0,
        bool simulateCapFault = false,
        bool simulateTamper = false,
        int timeoutMs = 15000);
    [[nodiscard]] OssTelemetryBridgeResult ossTelemetryBridgeSnapshot(
        const QString& workspaceRoot,
        bool allowLoopbackProbe = false,
        int timeoutMs = 4000);
    [[nodiscard]] OssNlsPlanResult ossNlsCompile(
        const QString& sequence,
        int timeoutMs = 4000);
    [[nodiscard]] OssNlsExecuteResult ossNlsExecute(
        const QString& workspaceRoot,
        const QString& sequence,
        bool confirmTier3 = false,
        int timeoutMs = 15000);
    [[nodiscard]] OssKonektikaOutcomeResult ossKonektikaReportOutcome(
        const OssKonektikaOutcomeReport& report,
        int timeoutMs = 6000);
    [[nodiscard]] MdeSimpleResult ossOperatorObserve(
        const QString& workspaceRoot,
        const QString& signalKind,
        const QString& subject,
        uint64_t durationMs = 1000,
        int timeoutMs = 3000);
    [[nodiscard]] OssOperatorModelResult ossOperatorModelSnapshot(
        const QString& workspaceRoot,
        int timeoutMs = 4000);
    [[nodiscard]] OssEvolutionResult ossWorkspaceEvolve(
        const QString& workspaceRoot,
        const QString& explicitContext = {},
        int timeoutMs = 4000);
    [[nodiscard]] OssEvolutionResult ossWorkspaceRevertEvolution(
        const QString& workspaceRoot,
        int timeoutMs = 4000);
    [[nodiscard]] OssRebalanceResult ossKinematicRebalance(
        const QString& workspaceRoot,
        uint32_t activeBackgroundJobs = 0,
        int timeoutMs = 4000);
    [[nodiscard]] OssAdaptFirmwareResult ossKinematicAdaptFirmware(
        const QString& workspaceRoot,
        const QString& targetId,
        const QString& note = {},
        int timeoutMs = 15000);
    [[nodiscard]] OssKinematicLedgerResult ossKinematicLedgerList(
        const QString& workspaceRoot,
        uint32_t limit = 64,
        int timeoutMs = 4000);
    [[nodiscard]] OssSentinelResult ossSentinelSnapshot(
        const QString& workspaceRoot,
        bool allowLoopbackProbe = false,
        int timeoutMs = 4000);

    struct MaiaCompileRpcResult {
        bool ok{false};
        QString error;
        int errorLine{0};
        QString bytecodeHex;
        QString bytecodeBlake3;
        uint32_t opCount{0};
        uint32_t dataBytes{0};
        uint32_t requiredCapsMask{0};
        QStringList disassembly;
        bool hostRan{false};
        bool hostHalted{false};
        bool hostContained{false};
        uint32_t hostSteps{0};
        int32_t hostLastValue{0};
        uint32_t hostFaults{0};
        QStringList hostEmittedValues;
        QStringList hostLogLines;
    };
    struct MaiaDeployRpcResult {
        bool ok{false};
        QString error;
        QString targetId;
        QString bundleId;
        QString wrosBlake3;
        QString bytecodeBlake3;
        int qemuExitCode{-1};
        bool rollbackTriggered{false};
        QStringList telemetryLines;
    };
    struct SysProcSampleInfo {
        uint32_t pid{0};
        QString comm;
        QString cmdline;
        uint64_t rssKib{0};
        uint64_t cpuTicks{0};
        int32_t niceVal{0};
        QString laneClass;
        bool throttleEligible{false};
    };
    struct SysTelemetryRpcResult {
        bool ok{false};
        QString error;
        uint64_t memTotalMib{0};
        uint64_t memAvailMib{0};
        uint32_t avgCpuMhz{0};
        int32_t peakTempMilliC{0};
        QString cgroupControllers;
        QString snapshotBlake3;
        std::vector<SysProcSampleInfo> processes;
    };
    struct SysThrottleRpcResult {
        bool ok{false};
        QString error;
        uint32_t pid{0};
        QString comm;
        int32_t previousNice{0};
        int32_t appliedNice{0};
        bool idleIoApplied{false};
        QString receiptBlake3;
    };
    struct BoundToolMatchInfo {
        QString name;
        QString backend;
        QString description;
    };
    struct LiveFabricRpcResult {
        bool ok{false};
        QString error;
        bool airgapOffline{true};
        bool konektikaOnline{false};
        uint64_t konektikaConnections{0};
        QString konektikaStage;
        QStringList konektikaMemoryHits;
        bool boundOnline{false};
        uint32_t boundHealthy{0};
        uint32_t boundTotal{0};
        QString boundBackendsSummary;
        std::vector<BoundToolMatchInfo> boundMatches;
        bool niiOnline{false};
        QString niiStatus;
        QString niiUptime;
        uint64_t niiHighCritical{0};
        QString niiTopics;
        QStringList niiRecentEvents;
        bool saasDexOnline{false};
        QString saasDexCompany;
        QString saasDexDbBackend;
        QString saasDexJournalHash;
        QString fabricBlake3;
    };
    struct BoundInvokeRpcResult {
        bool ok{false};
        QString error;
        QString toolName;
        uint32_t httpStatus{0};
        uint64_t latencyUs{0};
        bool approveCloud{false};
        QString responseExcerpt;
        QString receiptBlake3;
    };
    struct KonektikaNativeHealthRpcResult {
        bool ok{false};
        QString error;
        bool airgapOffline{true};
        bool nlgOnline{false};
        bool kreFirst{false};
        QString priorityChain;
        bool govOnline{false};
        bool govEnabled{false};
        bool govFailClosed{false};
        uint32_t seiFloorPct{0};
        uint64_t latencyUs{0};
    };
    struct KonektikaNativeAskRpcResult {
        bool ok{false};
        QString error;
        bool airgapOffline{true};
        QString responseText;
        QString synthesisSource;
        bool epistemicHonest{false};
        QStringList memoryHits;
        QStringList conceptLinks;
        uint64_t latencyUs{0};
        QString replyBlake3;
    };
    struct KonektikaFeedRpcResult {
        bool ok{false};
        QString error;
        bool dryRun{true};
        bool governanceOk{false};
        uint64_t memoriesSent{0};
        uint64_t connectionsSent{0};
        uint64_t duplicatesDropped{0};
        uint64_t secretsBlocked{0};
        QString batchBlake3;
        QString receiptBlake3;
        QString detail;
    };
    struct TensaImmuneRpcResult {
        bool ok{false};
        QString error;
        QString postureLevel;
        bool tensaShmAvailable{false};
        QString tensaStatus;
        uint32_t monitorsActive{0};
        QString peakSeverity;
        uint32_t activeCampaigns{0};
        uint64_t campaignEventsTotal{0};
        uint64_t blockedCount{0};
        uint64_t quarantinedCount{0};
        uint64_t countersignEntries{0};
        uint64_t countersignClaims{0};
        uint64_t countersignVerdicts{0};
        uint64_t decoyAlertCount{0};
        uint64_t decoyHighCritical{0};
        QStringList decoyRecentLines;
        uint64_t niiHighCritical{0};
        QStringList niiRecentEvents;
        QString immuneBlake3;
    };
    struct ComputeArtifactRpcInfo {
        QString name;
        QString path;
        bool present{false};
        uint64_t sizeBytes{0};
        QString precisionClass;
    };
    struct ComputeMeshRpcResult {
        bool ok{false};
        QString error;
        bool wheatmlReady{false};
        bool openblasVenvPresent{false};
        bool cpuOnlyVerified{false};
        uint32_t recommendedThreads{2};
        std::vector<ComputeArtifactRpcInfo> wheatmlArtifacts;
        bool mantaRayReady{false};
        QString mantaGatewayAddr;
        bool mantaGatewayOnline{false};
        bool mantaMcpPresent{false};
        uint64_t mantaEvidenceEntries{0};
        std::vector<ComputeArtifactRpcInfo> mantaArtifacts;
        QString meshBlake3;
    };
    struct ComputeJobPlanRpcResult {
        bool ok{false};
        QString error;
        QString engine;
        QString unitPrefix;
        uint32_t cpuQuotaPct{0};
        uint32_t memoryHighMib{0};
        uint32_t tasksMax{0};
        QStringList envCaps;
        QStringList argv;
        QString specBlake3;
    };
    struct SovereignWorkflowNodeRpcInfo {
        QString nodeId;
        QString domain;
        QString action;
        uint32_t requiredTier{0};
        QStringList dependsOn;
        QString rollbackAction;
        QString summary;
    };
    struct SovereignWorkflowRpcResult {
        bool ok{false};
        QString error;
        QString workflowId;
        QString intent;
        uint32_t maxRequiredTier{0};
        bool requiresTier3Confirm{false};
        bool immuneGateRequired{false};
        QString planBlake3;
        QStringList executionOrder;
        std::vector<SovereignWorkflowNodeRpcInfo> nodes;
    };
    struct SaasDexSnapshotRpcResult {
        bool ok{false};
        QString error;
        bool airgapOffline{true};
        bool online{false};
        QString status;
        QString companyId;
        QString companyName;
        QString dbBackend;
        bool fallbackActive{false};
        QString latestJournalHash;
        bool hashChainFormatValid{false};
        uint64_t latencyUs{0};
        QString standardizationNote;
        QString snapshotBlake3;
    };
    struct SaasDexTrialRpcResult {
        bool ok{false};
        QString error;
        bool balancedZeroDrift{false};
        int64_t driftCentavos{0};
        QString debitsDecimal;
        QString creditsDecimal;
        QString receiptBlake3;
    };
    struct KonektikaBottleneckRpcInfo {
        QString id;
        QString severity;
        QString detail;
        QString sanctionedRemediation;
    };
    struct KonektikaTelemetryRpcResult {
        bool ok{false};
        QString error;
        bool airgapOffline{true};
        bool dbAvailable{false};
        bool readOnlyVerified{false};
        QString currentStage;
        uint64_t operations{0};
        uint64_t memories{0};
        uint64_t connections{0};
        uint64_t connectionGateTarget{1500000};
        uint32_t connectionProgressBps{0};
        uint64_t dbSizeBytes{0};
        bool gatewayOnline{false};
        bool governanceOnline{false};
        bool nlgKreFirst{false};
        std::vector<KonektikaBottleneckRpcInfo> bottlenecks;
        QString telemetryBlake3;
    };
    struct AuditFindingRpcInfo {
        QString ruleId;
        QString severity;
        uint32_t lineNo{0};
        QString excerpt;
        QString remediation;
    };
    struct SourceAuditRpcResult {
        bool ok{false};
        QString error;
        QString targetLabel;
        uint32_t linesScanned{0};
        bool passed{false};
        uint32_t criticalBlocks{0};
        uint32_t warnings{0};
        std::vector<AuditFindingRpcInfo> findings;
        QString reportBlake3;
    };
    struct ReceiptChainRpcResult {
        bool ok{false};
        QString error;
        bool valid{false};
        uint64_t linksChecked{0};
        bool hasBrokenSeq{false};
        uint64_t firstBrokenSeq{0};
        QString reason;
        QString tailBlake3;
    };

    [[nodiscard]] MaiaCompileRpcResult maiaCompileVerify(
        const QString& source,
        uint32_t grantedCaps = 1u,
        int timeoutMs = 4000);
    [[nodiscard]] MaiaDeployRpcResult maiaDeployBareMetal(
        const QString& workspaceRoot,
        const QString& targetId,
        const QString& bundleId,
        const QString& source,
        uint32_t grantedCaps = 7u,
        int timeoutMs = 15000);
    [[nodiscard]] SysTelemetryRpcResult ossSysTelemetrySnapshot(
        uint32_t topN = 16u,
        int timeoutMs = 4000);
    [[nodiscard]] SysThrottleRpcResult ossSysThrottlePid(
        uint32_t pid,
        int32_t niceLevel = 15,
        bool idleIo = true,
        int timeoutMs = 4000);
    [[nodiscard]] LiveFabricRpcResult ossLiveFabricSnapshot(
        bool allowLoopback = false,
        const QString& queryHint = {},
        int timeoutMs = 6000);
    [[nodiscard]] BoundInvokeRpcResult ossBoundInvokeLocal(
        const QString& toolName,
        const QString& argsJson = QStringLiteral("{}"),
        bool allowLoopback = true,
        bool tier3Confirmed = false,
        int timeoutMs = 6000);
    [[nodiscard]] KonektikaNativeHealthRpcResult ossKonektikaNativeHealth(
        bool allowLoopback = false,
        int timeoutMs = 4000);
    [[nodiscard]] KonektikaNativeAskRpcResult ossKonektikaNativeAsk(
        const QString& prompt,
        bool allowLoopback = false,
        int timeoutMs = 6000);
    [[nodiscard]] KonektikaFeedRpcResult ossKonektikaFeedWorkspace(
        const QString& workspaceTag,
        bool liveDispatch = false,
        int timeoutMs = 6000);
    [[nodiscard]] TensaImmuneRpcResult ossTensaImmuneSnapshot(
        bool allowLoopbackNii = false,
        int timeoutMs = 4000);
    [[nodiscard]] ComputeMeshRpcResult ossComputeMeshSnapshot(
        bool allowLoopbackGateway = false,
        int timeoutMs = 4000);
    [[nodiscard]] ComputeJobPlanRpcResult ossComputeMeshPlanJob(
        const QString& engine,
        const QString& mode,
        uint32_t cpuQuotaPct = 75u,
        uint32_t memoryHighMib = 1024u,
        int timeoutMs = 4000);
    [[nodiscard]] SovereignWorkflowRpcResult ossWorkflowSynthesize(
        const QString& intent,
        const QString& immunePosture = QStringLiteral("NOMINAL"),
        bool killSwitchActive = false,
        int timeoutMs = 4000);

    /// One built-in sovereign workflow template served by the kernel.
    struct WorkflowBuiltinInfo {
        QString workflowId;
        QString intent;
        uint8_t maxRequiredTier{0};
        bool requiresTier3Confirm{false};
        QString planBlake3;
        uint64_t nodeCount{0};
    };
    struct WorkflowBuiltinsRpcResult {
        bool ok{false};
        std::vector<WorkflowBuiltinInfo> workflows;
        QString error;
    };
    [[nodiscard]] WorkflowBuiltinsRpcResult ossWorkflowBuiltins(int timeoutMs = 6000);
    [[nodiscard]] SaasDexSnapshotRpcResult ossSaasDexSnapshot(
        bool allowLoopback = false,
        int timeoutMs = 4000);
    [[nodiscard]] SaasDexTrialRpcResult ossSaasDexTrialCheck(
        int timeoutMs = 4000);
    [[nodiscard]] KonektikaTelemetryRpcResult ossKonektikaTelemetrySnapshot(
        bool allowLoopback = false,
        int timeoutMs = 4000);
    [[nodiscard]] SourceAuditRpcResult ossAuditSourcePath(
        const QString& targetPath,
        bool strictRust = true,
        int timeoutMs = 4000);
    [[nodiscard]] ReceiptChainRpcResult ossAuditVerifyChain(
        int timeoutMs = 4000);

    // ---- Compliance posture & evidence (non-blocking typed wrappers) ----
    /// Enqueue exactly one `compliance_status` RPC (params: workspace_root) on the bounded
    /// async worker and deliver the strictly parsed result through `callback`.
    ///
    /// Delivery inherits the async dispatcher's weak-receiver contract: the callback runs on
    /// the main thread only while `receiver` is alive, and the session token is injected by
    /// the existing dispatch path (never by the caller). A pending request is cancelled - its
    /// callback then observes ok=false with error "CANCELLED" - when `receiver` is destroyed,
    /// when the same receiver issues another request of the same kind, or when a request for
    /// the same receiver targets a different workspace root. There are no retries.
    /// Must be called from the client's owning thread.
    void complianceStatusAsync(
        const QString& workspaceRoot,
        QObject* receiver,
        std::function<void(ComplianceStatusResult)> callback);
    /// Same contract as complianceStatusAsync, for `compliance_evidence_pack`.
    void complianceEvidencePackAsync(
        const QString& workspaceRoot,
        QObject* receiver,
        std::function<void(ComplianceEvidenceResult)> callback);

private:
    std::optional<MsgValue> callRpc(const MsgValue& request, int timeoutMs, QString& errOut);
    std::optional<MsgValue> callUdsRpc(
        const MsgValue& request,
        int timeoutMs,
        QString& errOut,
        const std::atomic<bool>* cancelFlag = nullptr,
        const std::atomic<bool>* cancelAllFlag = nullptr);
    /// Raw-fd variant used for SCM_RIGHTS descriptor handoff (sealed memfd SHM arenas).
    /// Reads directly from the socket descriptor so ancillary data is never discarded.
    std::optional<MsgValue> callUdsRpcWithFd(
        const MsgValue& request,
        int timeoutMs,
        QString& errOut,
        int& receivedFd);
    /// Fetch a session slot's sealed memfd over SCM_RIGHTS and arm it for slot-bound identity.
    bool attachShmSlot(uint16_t slotId, const QString& sessionToken, int timeoutMs);
    /// Clear the tracked RDE session/slot binding for this client's SHM channel.
    void clearShmSlotBinding();

    // Compliance async bookkeeping (owning thread only): one pending entry per receiver,
    // tracking at most one in-flight request of each kind.
    struct ComplianceAsyncOp {
        std::shared_ptr<std::atomic<bool>> cancel;
        QMetaObject::Connection destroyConn;
    };
    struct ComplianceAsyncPending {
        QPointer<QObject> receiver;
        QString workspaceRoot;
        ComplianceAsyncOp status;
        ComplianceAsyncOp pack;
    };
    [[nodiscard]] std::shared_ptr<std::atomic<bool>> armComplianceAsync(
        QObject* receiver,
        const QString& workspaceRoot,
        bool evidencePack);
    void finishComplianceAsync(
        QObject* receiver,
        bool evidencePack,
        const std::shared_ptr<std::atomic<bool>>& cancelFlag);
    void pruneComplianceAsyncPending();

    QLocalSocket socket_;
    QString socketPath_;
    QString lastError_;
    QString sessionToken_;
    /// Slot-bound SHM lifecycle state (owning thread): the RDE session/slot that
    /// owns the currently attached SHM channel, or empty/-1 for a general channel.
    int shmBoundSlotId_{-1};
    QString shmBoundSessionId_;
    uint64_t lastKernelNs_{0};
    uint64_t lastRttNs_{0};
    std::array<uint64_t, 16> recentPingRttNs_{};
    std::array<uint64_t, 16> recentPingKernelNs_{};
    std::size_t pingRingCount_{0};
    std::size_t pingRingCursor_{0};
    uint64_t lastPingRttNs_{0};

    struct AsyncWorkerState;
    uint64_t enqueueAsyncRpcOn(
        AsyncWorkerState& worker,
        const MsgValue& request,
        int timeoutMs,
        std::shared_ptr<std::atomic<bool>> cancelFlag,
        QObject* receiver,
        std::function<void(std::optional<MsgValue>, QString)> callback);
    /// Shared monotonically increasing connection/async generation. Incremented by
    /// cancelAllAsyncRpc()/disconnectFromKernel(); worker callbacks capture the value
    /// at enqueue time and stale completions are converted to "CANCELLED" on delivery.
    std::shared_ptr<std::atomic<uint64_t>> connectionEpoch_;
    std::unique_ptr<AsyncWorkerState> asyncWorker_;
    std::unique_ptr<AsyncWorkerState> fastAsyncWorker_;
    std::atomic<uint64_t> nextAsyncReqId_{1};
    QHash<QObject*, ComplianceAsyncPending> complianceAsyncPending_;
};

}  // namespace wright::ipc
