#include "wright_opencode_panel.hpp"

#include <QApplication>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTemporaryDir>
#include <QThread>

#include <functional>
#include <iostream>

namespace {

bool pumpUntil(const std::function<bool()>& predicate, int timeoutMs)
{
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < timeoutMs) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        if (predicate()) return true;
        QThread::msleep(5);
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    return predicate();
}

const char* kFakeOpenCode = R"PY(#!/usr/bin/env python3
import json
import sys

session = "ses_fake_opencode"
prompt_id = None

def send(obj):
    print(json.dumps(obj, separators=(",", ":")), flush=True)

for raw in sys.stdin:
    try:
        obj = json.loads(raw)
    except Exception:
        continue
    method = obj.get("method")
    req_id = obj.get("id")
    if method == "initialize" and req_id is not None:
        send({"jsonrpc":"2.0","id":req_id,"result":{
            "protocolVersion":1,
            "agentInfo":{"name":"OpenCode","version":"test-1"},
            "agentCapabilities":{"loadSession":False,"promptCapabilities":{"image":False}}}})
    elif method == "session/new" and req_id is not None:
        send({"jsonrpc":"2.0","id":req_id,"result":{
            "sessionId":session,
            "configOptions":[
                {"id":"model","currentValue":"model-one","options":[
                    {"value":"model-one","name":"Model One"},
                    {"value":"model-two","name":"Model Two"}]},
                {"id":"mode","currentValue":"build","options":[
                    {"value":"build","name":"Build"},
                    {"value":"plan","name":"Plan"}]}
            ]}})
    elif method == "session/set_config_option" and req_id is not None:
        send({"jsonrpc":"2.0","id":req_id,"result":{"configOptions":[]}})
    elif method == "session/prompt" and req_id is not None:
        prompt_id = req_id
        send({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":session,
            "update":{"sessionUpdate":"agent_message_chunk",
                      "content":{"type":"text","text":"Hello "}}}})
        send({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":session,
            "update":{"sessionUpdate":"agent_message_chunk",
                      "content":{"type":"text","text":"world"}}}})
        send({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":session,
            "update":{"sessionUpdate":"tool_call","toolCallId":"tool-1",
                      "title":"Edit file","kind":"edit","status":"pending"}}})
        send({"jsonrpc":"2.0","id":"perm-1","method":"session/request_permission","params":{
            "sessionId":session,
            "toolCall":{"toolCallId":"tool-1","title":"Edit file","kind":"edit",
                        "rawInput":{"path":"src/main.rs"}},
            "options":[
                {"optionId":"allow-once","name":"Allow once","kind":"allow_once"},
                {"optionId":"allow-always","name":"Allow for session","kind":"allow_always"},
                {"optionId":"reject-once","name":"Reject","kind":"reject_once"}]}})
    elif req_id == "perm-1" and isinstance(obj.get("result"), dict):
        send({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":session,
            "update":{"sessionUpdate":"tool_call_update","toolCallId":"tool-1",
                      "status":"completed"}}})
        if prompt_id is not None:
            send({"jsonrpc":"2.0","id":prompt_id,"result":{"stopReason":"end_turn"}})
            prompt_id = None
)PY";

}  // namespace

int main(int argc, char** argv)
{
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);

    QTemporaryDir temp;
    if (!temp.isValid()) {
        std::cerr << "FAIL opencode-test: cannot create temporary directory\n";
        return 1;
    }
    const QString root = temp.path();
    const QString workspace = root + QStringLiteral("/workspace");
    const QString binDir = root + QStringLiteral("/bin");
    if (!QDir().mkpath(workspace) || !QDir().mkpath(binDir)) {
        std::cerr << "FAIL opencode-test: cannot create test directories\n";
        return 1;
    }
    const QString fakeBinary = binDir + QStringLiteral("/opencode");
    QFile script(fakeBinary);
    if (!script.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        std::cerr << "FAIL opencode-test: cannot write mock opencode\n";
        return 1;
    }
    script.write(kFakeOpenCode);
    script.close();
    if (!QFile::setPermissions(fakeBinary,
            QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner)) {
        std::cerr << "FAIL opencode-test: cannot chmod mock opencode\n";
        return 1;
    }
    const QByteArray oldPath = qgetenv("PATH");
    qputenv("PATH", QByteArray(binDir.toUtf8()) + ":" + oldPath);

    wright::agents::WrightOpenCodePanel panel;
    panel.setWorkspaceRoot(workspace);
    panel.show();
    if (!pumpUntil([&panel]() { return panel.isReady(); }, 8000)) {
        std::cerr << "FAIL opencode-test: ACP handshake/session did not become ready; status="
                  << panel.statusText().toStdString() << " transcript="
                  << panel.transcriptText().toStdString() << "\n";
        return 1;
    }
    if (panel.agentName() != QStringLiteral("OpenCode") ||
        panel.agentVersion() != QStringLiteral("test-1") ||
        panel.sessionId() != QStringLiteral("ses_fake_opencode")) {
        std::cerr << "FAIL opencode-test: unexpected agent/session identity\n";
        return 1;
    }
    auto* modelCombo = panel.findChild<QComboBox*>(QStringLiteral("OpenCodeModelCombo"));
    auto* modeCombo = panel.findChild<QComboBox*>(QStringLiteral("OpenCodeModeCombo"));
    if (!modelCombo || modelCombo->count() != 2 ||
        modelCombo->currentData().toString() != QStringLiteral("model-one") ||
        !modeCombo || modeCombo->count() != 2 ||
        modeCombo->currentData().toString() != QStringLiteral("build")) {
        std::cerr << "FAIL opencode-test: ACP session config options were not populated\n";
        return 1;
    }
    auto* input = panel.findChild<QPlainTextEdit*>(QStringLiteral("OpenCodeInput"));
    auto* allowOnce = panel.findChild<QPushButton*>(QStringLiteral("OpenCodeAllowBtn"));
    if (!input || !allowOnce) {
        std::cerr << "FAIL opencode-test: panel controls missing\n";
        return 1;
    }
    input->setPlainText(QStringLiteral("Build this workspace"));
    panel.sendPrompt();
    if (!pumpUntil([&panel, allowOnce]() {
            return panel.transcriptText().contains(QStringLiteral("Hello world")) &&
                   panel.transcriptText().contains(QStringLiteral("[tool] Edit file")) &&
                   allowOnce->isVisible();
        }, 5000)) {
        std::cerr << "FAIL opencode-test: streaming or permission prompt did not arrive; transcript="
                  << panel.transcriptText().toStdString() << "\n";
        return 1;
    }
    allowOnce->click();
    if (!pumpUntil([&panel, allowOnce]() {
            return !allowOnce->isVisible() && panel.isReady() &&
                   panel.statusText() == QStringLiteral("Connected");
        }, 5000)) {
        std::cerr << "FAIL opencode-test: permission response/prompt completion did not settle\n";
        return 1;
    }
    const QString transcript = panel.transcriptText();
    if (!transcript.contains(QStringLiteral("Build this workspace")) ||
        !transcript.contains(QStringLiteral("completed"))) {
        std::cerr << "FAIL opencode-test: transcript did not retain user/tool completion evidence\n";
        return 1;
    }
    panel.disconnectBackend();
    qputenv("PATH", oldPath);
    std::cout << "PASS opencode-panel: handshake + configOptions + streamed text + tool events + explicit permission approval\n";
    return 0;
}
