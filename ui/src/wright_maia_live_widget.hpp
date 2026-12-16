#pragma once

#include <QString>
#include <QStringList>
#include <QWidget>

#include <cstdint>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;

namespace wright::ui {

/// View model for one Maia compile + contained host VM verification pass.
struct MaiaCompileViewResult {
    bool ok = false;
    QString error;
    int errorLine = 0;
    QString bytecodeHex;
    QString bytecodeBlake3;
    uint32_t opCount = 0;
    uint32_t dataBytes = 0;
    uint32_t requiredCapsMask = 0;
    QStringList disassembly;
    bool hostRan = false;
    bool hostHalted = false;
    bool hostContained = false;
    uint32_t hostSteps = 0;
    int32_t hostLastValue = 0;
    uint32_t hostFaults = 0;
    QStringList hostEmittedValues;
    QStringList hostLogLines;
};

/// View model for one signed bare-metal deploy to the Wright OSS Ring-2 VM.
struct MaiaLiveDeployViewResult {
    bool ok = false;
    QString error;
    QString targetId;
    QString bundleId;
    QString wrosBlake3;
    QString bytecodeBlake3;
    int qemuExitCode = -1;
    bool rollbackTriggered = false;
    QStringList telemetryLines;
};

/// Frontier Atelier Maia live authoring surface:
/// - Preset-backed Maia source editor with an explicit granted-capability mask
/// - Compile + contained host VM verification request path
/// - Signed bare-metal Wright OSS deploy request path
/// - Read-only bytecode/disassembly, host trace, and QEMU telemetry readouts
/// The widget is fully decoupled from the IPC client: it renders supplied view
/// models and emits intent signals that an owning controller wires to the kernel.
class WrightMaiaLiveWidget : public QWidget {
    Q_OBJECT
public:
    explicit WrightMaiaLiveWidget(QWidget* parent = nullptr);

    void setCompileResult(const MaiaCompileViewResult& res);
    void setDeployResult(const MaiaLiveDeployViewResult& res);
    void setBusy(bool busy);

    [[nodiscard]] QString currentSource() const;
    [[nodiscard]] uint32_t currentGrantedCaps() const;

signals:
    void compileRequested(const QString& source, uint32_t grantedCaps);
    void deployRequested(const QString& source, uint32_t grantedCaps);

private:
    void buildUi();
    void applyPreset(int index);
    void requestCompile();
    void requestDeploy();
    void renderMetrics();
    void renderCompile();
    void renderDeploy();
    void renderIdle();

    QComboBox* presetCombo_{nullptr};
    QLineEdit* capsEdit_{nullptr};
    QPushButton* compileBtn_{nullptr};
    QPushButton* deployBtn_{nullptr};
    QLabel* metricsLabel_{nullptr};
    QPlainTextEdit* sourceEditor_{nullptr};
    QTabWidget* resultTabs_{nullptr};
    QPlainTextEdit* disassemblyView_{nullptr};
    QPlainTextEdit* hostTraceView_{nullptr};
    QPlainTextEdit* qemuView_{nullptr};

    MaiaCompileViewResult lastCompile_;
    MaiaLiveDeployViewResult lastDeploy_;
    bool hasCompile_{false};
    bool hasDeploy_{false};
    bool busy_{false};
};

}  // namespace wright::ui
