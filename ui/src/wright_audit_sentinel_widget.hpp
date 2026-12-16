#pragma once

#include <QString>
#include <QWidget>

#include <cstdint>
#include <vector>

class QCheckBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

namespace wright::ui {

/// One anti-hallucination finding emitted by the source audit engine. A
/// finding is a claim that must be sanctioned by a rule id and a remediation:
/// the widget never invents either, it renders exactly what the controller
/// verified.
struct AuditFindingRow {
    QString ruleId;
    QString severity;  // CRITICAL_BLOCK | WARNING | INFO (free-form tolerated)
    uint32_t lineNo = 0;
    QString excerpt;
    QString remediation;
};

/// Decoupled snapshot of one source/diff sovereignty audit. The widget never
/// talks to the kernel client: an owning controller runs the audit and feeds
/// this immutable view back for rendering.
struct SourceAuditView {
    bool ok = false;
    QString error;
    QString targetLabel;
    uint32_t linesScanned = 0;
    bool passed = false;
    uint32_t criticalBlocks = 0;
    uint32_t warnings = 0;
    std::vector<AuditFindingRow> findings;
    QString reportBlake3;
};

/// Decoupled snapshot of one BLAKE3 receipt-chain verification pass over the
/// immutable journal sequence.
struct ReceiptChainView {
    bool valid = false;
    uint64_t linksChecked = 0;
    bool hasBrokenSeq = false;
    uint64_t firstBrokenSeq = 0;
    QString reason;
    QString tailBlake3;
};

/// Frontier Atelier audit sentinel:
/// - Top bar: target file/diff path, the Strict Rust Production Gate toggle and
///   the two dispatch buttons (source audit, BLAKE3 receipt-chain verify)
/// - Two sovereignty banners: the anti-hallucination gate (PASS/BLOCKED with
///   exact critical/warning counts and report_blake3) and the cryptographic
///   receipt chain (INTACT/BROKEN with links checked and tail_blake3)
/// - Findings table: rule, color-coded severity chip, line, excerpt and the
///   sanctioned remediation for every block
///
/// The widget is strictly event-driven: it owns no timers and repeats no
/// polling loops.
class WrightAuditSentinelWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightAuditSentinelWidget(QWidget* parent = nullptr);

    void setSourceAuditView(const SourceAuditView& view);
    void setReceiptChainView(const ReceiptChainView& view);
    void setBusy(bool busy);

signals:
    void auditPathRequested(const QString& targetPath, bool strictRustMode);
    void verifyReceiptChainRequested();

private:
    void buildUi();
    void renderGateBanner();
    void renderReceiptBanner();
    void renderFindings();
    void renderBusy();
    void dispatchAudit();
    void dispatchVerify();

    QLineEdit* pathInput_{nullptr};
    QCheckBox* strictCheck_{nullptr};
    QPushButton* auditBtn_{nullptr};
    QPushButton* verifyBtn_{nullptr};
    QLabel* busyPill_{nullptr};

    QFrame* gateBanner_{nullptr};
    QLabel* gateState_{nullptr};
    QLabel* gateDetail_{nullptr};

    QFrame* receiptBanner_{nullptr};
    QLabel* receiptState_{nullptr};
    QLabel* receiptDetail_{nullptr};

    QLabel* findingsHeader_{nullptr};
    QTableWidget* findingsTable_{nullptr};

    SourceAuditView sourceView_;
    ReceiptChainView receiptView_;
    bool hasSourceView_{false};
    bool hasReceiptView_{false};
    bool busy_{false};
};

}  // namespace wright::ui
