#include "wright_agent_chat_panel.hpp"

#include "kernel_client.hpp"
#include "wright_settings.hpp"

#include <QComboBox>
#include <QDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QShortcut>
#include <QSplitter>
#include <QTextCursor>
#include <QUrl>
#include <QVBoxLayout>

namespace wright::agents {

namespace {

constexpr int kMaxTranscriptTurns = 24;
constexpr int kMaxTurnBytes = 256 * 1024;
constexpr int kMaxErrorBodyBytes = 4096;

QString elideBytes(const QString& text, int cap) {
    if (text.toUtf8().size() <= cap) {
        return text;
    }
    QString out = text;
    out.truncate(cap);
    return out + QStringLiteral("\n[truncated]");
}

}  // namespace

WrightAgentChatPanel::WrightAgentChatPanel(QWidget* parent) : QWidget(parent) {
    buildUi();
}

QNetworkAccessManager* WrightAgentChatPanel::network() {
    if (!network_) {
        network_ = new QNetworkAccessManager(this);
    }
    return network_;
}

void WrightAgentChatPanel::buildUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(6);

    auto* top = new QHBoxLayout();
    providerCombo_ = new QComboBox(this);
    providerCombo_->setMinimumWidth(150);
    modelCombo_ = new QComboBox(this);
    modelCombo_->setEditable(true);
    modelCombo_->setMinimumWidth(180);
    baseUrlEdit_ = new QLineEdit(this);
    baseUrlEdit_->setPlaceholderText(QStringLiteral("Provider base URL (overrides the preset)"));
    credentialButton_ = new QPushButton(QStringLiteral("Credentials"), this);
    modelsButton_ = new QPushButton(QStringLiteral("Models"), this);
    vaultLabel_ = new QLabel(QStringLiteral("vault: unknown"), this);
    top->addWidget(new QLabel(QStringLiteral("Provider"), this));
    top->addWidget(providerCombo_);
    top->addWidget(new QLabel(QStringLiteral("Model"), this));
    top->addWidget(modelCombo_, 1);
    top->addWidget(credentialButton_);
    top->addWidget(modelsButton_);
    top->addWidget(vaultLabel_);
    root->addLayout(top);

    auto* urlRow = new QHBoxLayout();
    urlRow->addWidget(new QLabel(QStringLiteral("Endpoint"), this));
    urlRow->addWidget(baseUrlEdit_, 1);
    root->addLayout(urlRow);

    auto* split = new QSplitter(Qt::Vertical, this);
    transcript_ = new QPlainTextEdit(split);
    transcript_->setReadOnly(true);
    transcript_->setPlaceholderText(
        QStringLiteral("Chat with any agent provider. Credentials live in the encrypted vault."));
    input_ = new QPlainTextEdit(split);
    input_->setPlaceholderText(QStringLiteral("Message... (Ctrl+Enter to send)"));
    input_->setMaximumHeight(120);
    split->addWidget(transcript_);
    split->addWidget(input_);
    split->setStretchFactor(0, 4);
    split->setStretchFactor(1, 1);
    root->addWidget(split, 1);

    auto* bottom = new QHBoxLayout();
    stopButton_ = new QPushButton(QStringLiteral("Stop"), this);
    stopButton_->setEnabled(false);
    sendButton_ = new QPushButton(QStringLiteral("Send"), this);
    bottom->addStretch(1);
    bottom->addWidget(stopButton_);
    bottom->addWidget(sendButton_);
    root->addLayout(bottom);

    connect(sendButton_, &QPushButton::clicked, this, &WrightAgentChatPanel::sendCurrentMessage);
    connect(stopButton_, &QPushButton::clicked, this, &WrightAgentChatPanel::abortActiveRequest);
    connect(credentialButton_, &QPushButton::clicked, this,
            &WrightAgentChatPanel::openCredentialManager);
    connect(modelsButton_, &QPushButton::clicked, this, &WrightAgentChatPanel::fetchModels);
    connect(providerCombo_, &QComboBox::currentIndexChanged, this, [this](int index) {
        loadProviderIntoUi(index);
    });
    auto* sendShortcut = new QShortcut(QKeySequence(QStringLiteral("Ctrl+Return")), input_);
    connect(sendShortcut, &QShortcut::activated, this, &WrightAgentChatPanel::sendCurrentMessage);
}

void WrightAgentChatPanel::attachKernel(wright::ipc::WrightKernelClient* client) {
    client_ = client;
    refreshProviders();
    refreshVaultStatus();
}

QString WrightAgentChatPanel::currentProviderId() const {
    const int index = providerCombo_->currentIndex();
    if (index < 0 || index >= providers_.size()) {
        return {};
    }
    return providers_[index].id;
}

void WrightAgentChatPanel::refreshProviders() {
    if (!client_) {
        return;
    }
    const auto res = client_->agentProvidersList();
    if (!res.ok) {
        appendTranscript(QStringLiteral("system"),
                         QStringLiteral("Provider registry unavailable: %1").arg(res.error));
        return;
    }
    providers_ = QVector<wright::ipc::AgentProviderInfo>(res.providers.begin(),
                                                        res.providers.end());
    const QString previous = currentProviderId();
    providerCombo_->blockSignals(true);
    providerCombo_->clear();
    for (const auto& p : providers_) {
        providerCombo_->addItem(p.label.isEmpty() ? p.id : p.label);
    }
    int restore = 0;
    for (int i = 0; i < providers_.size(); ++i) {
        if (providers_[i].id == previous) {
            restore = i;
        }
    }
    if (previous.isEmpty()) {
        // First load: honor frontier settings defaults (local-first if asked,
        // otherwise the operator's configured default provider).
        auto& store = wright::settings::Store::instance();
        QString preferred;
        if (store.boolValue(QStringLiteral("engines.preferLocalInference"))) {
            preferred = QStringLiteral("ollama-local");
        }
        if (preferred.isEmpty()) {
            preferred = store.stringValue(QStringLiteral("agents.defaultProvider"));
        }
        if (!preferred.isEmpty()) {
            for (int i = 0; i < providers_.size(); ++i) {
                if (providers_[i].id == preferred) {
                    restore = i;
                    break;
                }
            }
        }
    }
    providerCombo_->setCurrentIndex(restore);
    providerCombo_->blockSignals(false);
    loadProviderIntoUi(restore);
}

void WrightAgentChatPanel::loadProviderIntoUi(int index) {
    if (index < 0 || index >= providers_.size()) {
        return;
    }
    const auto& p = providers_[index];
    QString baseUrl = p.defaultBaseUrl;
    // AI Engines settings override local preset endpoints (loopback-validated
    // at the settings layer; empty means keep the preset default).
    auto& store = wright::settings::Store::instance();
    if (p.id == QLatin1String("ollama-local")) {
        const QString configured = store.stringValue(QStringLiteral("engines.ollamaBaseUrl"));
        if (!configured.isEmpty()) {
            baseUrl = configured;
        }
    } else if (p.id == QLatin1String("llama-server-local")) {
        const QString configured = store.stringValue(QStringLiteral("engines.llamaBaseUrl"));
        if (!configured.isEmpty()) {
            baseUrl = configured;
        }
    }
    baseUrlEdit_->setText(baseUrl);
    baseUrlEdit_->setPlaceholderText(
        p.defaultBaseUrl.isEmpty()
            ? QStringLiteral("Base URL required for this provider")
            : QStringLiteral("Default: %1").arg(p.defaultBaseUrl));
}

void WrightAgentChatPanel::refreshVaultStatus() {
    if (!client_) {
        vaultLabel_->setText(QStringLiteral("vault: kernel offline"));
        return;
    }
    const auto st = client_->agentVaultStatus();
    if (!st.ok) {
        vaultLabel_->setText(QStringLiteral("vault: error"));
        return;
    }
    vaultLabel_->setText(st.unlocked
                             ? QStringLiteral("vault: unlocked (%1 credentials)").arg(st.credentialCount)
                             : QStringLiteral("vault: locked"));
}

QString WrightAgentChatPanel::selectedBaseUrl() const {
    QString url = baseUrlEdit_->text().trimmed();
    if (url.isEmpty()) {
        const int index = providerCombo_->currentIndex();
        if (index >= 0 && index < providers_.size()) {
            url = providers_[index].defaultBaseUrl;
        }
    }
    while (url.endsWith(QLatin1Char('/'))) {
        url.chop(1);
    }
    return url;
}

bool WrightAgentChatPanel::resolveCredential(QString& secret, QString& headerName, QString& error) {
    if (!client_) {
        error = QStringLiteral("kernel client is not attached");
        return false;
    }
    const QString providerId = currentProviderId();
    if (providerId.isEmpty()) {
        error = QStringLiteral("no provider selected");
        return false;
    }
    const auto cred = client_->agentProviderGetCredential(providerId);
    if (!cred.ok) {
        error = cred.error.isEmpty() ? QStringLiteral("credential unavailable") : cred.error;
        return false;
    }
    secret = cred.secret;
    headerName = cred.headerName;
    return true;
}

void WrightAgentChatPanel::appendTranscript(const QString& who, const QString& text, bool asHtml) {
    Q_UNUSED(asHtml);
    transcript_->appendPlainText(QStringLiteral("[%1] %2").arg(who, text));
}

void WrightAgentChatPanel::setBusy(bool busy) {
    busy_ = busy;
    sendButton_->setEnabled(!busy);
    stopButton_->setEnabled(busy);
    input_->setEnabled(!busy);
}

void WrightAgentChatPanel::sendCurrentMessage() {
    if (busy_) {
        return;
    }
    const QString text = input_->toPlainText().trimmed();
    if (text.isEmpty()) {
        return;
    }
    const QString providerId = currentProviderId();
    const QString model = modelCombo_->currentText().trimmed();
    const QString baseUrl = selectedBaseUrl();
    if (providerId.isEmpty() || model.isEmpty() || baseUrl.isEmpty()) {
        appendTranscript(QStringLiteral("system"),
                         QStringLiteral("Select a provider, a model and an endpoint first."));
        return;
    }
    // Frontier egress gate: fail closed on plain-HTTP non-loopback endpoints
    // (credentials would cross the LAN in cleartext). Loopback and official
    // HTTPS provider endpoints are always permitted.
    {
        const QUrl url(baseUrl);
        const QString host = url.host();
        const bool loopback = host == QLatin1String("127.0.0.1") ||
                              host == QLatin1String("localhost") || host == QLatin1String("::1");
        const bool tls = url.scheme() == QLatin1String("https");
        if (!loopback && !tls && !wright::settings::Store::instance().boolValue(
                                        QStringLiteral("agents.allowLoopback"))) {
            appendTranscript(QStringLiteral("system"),
                             QStringLiteral("Blocked: plain-HTTP endpoint %1 is not loopback "
                                            "and would expose credentials in cleartext. Use an "
                                            "HTTPS or loopback endpoint, or enable \"Allow "
                                            "non-loopback chat endpoints\" in Settings.")
                                 .arg(host));
            return;
        }
    }
    QString secret;
    QString headerName;
    QString error;
    if (!resolveCredential(secret, headerName, error)) {
        appendTranscript(QStringLiteral("system"),
                         QStringLiteral("Credential unavailable: %1").arg(error));
        return;
    }

    const int index = providerCombo_->currentIndex();
    const QString dialect =
        (index >= 0 && index < providers_.size()) ? providers_[index].dialect : QStringLiteral("openai");
    activeDialect_ = dialect;

    QJsonArray messages;
    for (const auto& turn : turns_) {
        messages.append(QJsonObject{{QStringLiteral("role"), turn.role},
                                    {QStringLiteral("content"), turn.content}});
    }
    messages.append(QJsonObject{{QStringLiteral("role"), QStringLiteral("user")},
                                {QStringLiteral("content"), text}});

    QUrl url;
    QJsonObject body;
    if (dialect == QLatin1String("anthropic")) {
        url = QUrl(baseUrl + QStringLiteral("/v1/messages"));
        body = QJsonObject{{QStringLiteral("model"), model},
                           {QStringLiteral("max_tokens"), 4096},
                           {QStringLiteral("messages"), messages},
                           {QStringLiteral("stream"), true}};
    } else {
        url = QUrl(baseUrl + QStringLiteral("/chat/completions"));
        body = QJsonObject{{QStringLiteral("model"), model},
                           {QStringLiteral("messages"), messages},
                           {QStringLiteral("stream"), true}};
    }
    if (!url.isValid() || url.scheme().isEmpty()) {
        appendTranscript(QStringLiteral("system"), QStringLiteral("Invalid endpoint URL."));
        return;
    }

    QNetworkRequest request(url);
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    const int pIndex = providerCombo_->currentIndex();
    const QString auth =
        (pIndex >= 0 && pIndex < providers_.size()) ? providers_[pIndex].auth : QStringLiteral("bearer");
    if (auth == QLatin1String("bearer")) {
        request.setRawHeader("Authorization", QByteArray("Bearer ") + secret.toUtf8());
    } else if (auth == QLatin1String("anthropic_key")) {
        request.setRawHeader("x-api-key", secret.toUtf8());
        request.setRawHeader("anthropic-version", "2023-06-01");
    } else if (auth == QLatin1String("custom_header")) {
        const QString name = headerName.isEmpty() ? QStringLiteral("Authorization") : headerName;
        request.setRawHeader(name.toUtf8(), secret.toUtf8());
    }

    appendTranscript(QStringLiteral("you"), text);
    turns_.append(ChatTurn{QStringLiteral("user"), text});
    while (turns_.size() > kMaxTranscriptTurns) {
        turns_.removeFirst();
    }
    input_->clear();
    pendingAssistantText_.clear();
    streamBuffer_.clear();
    streamDone_ = false;

    activeReply_ = network()->post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));
    setBusy(true);
    connect(activeReply_, &QNetworkReply::readyRead, this, &WrightAgentChatPanel::onStreamReadyRead);
    connect(activeReply_, &QNetworkReply::finished, this, &WrightAgentChatPanel::onStreamFinished);
    secret.fill(QChar(u'\0'));
}

void WrightAgentChatPanel::abortActiveRequest() {
    if (activeReply_) {
        activeReply_->abort();
    }
}

void WrightAgentChatPanel::onStreamReadyRead() {
    if (!activeReply_) {
        return;
    }
    streamBuffer_ += activeReply_->readAll();
    int sep = 0;
    while ((sep = streamBuffer_.indexOf("\n\n")) >= 0) {
        const QByteArray block = streamBuffer_.left(sep);
        streamBuffer_.remove(0, sep + 2);
        handleSseBlock(block);
    }
    if (streamBuffer_.size() > kMaxTurnBytes) {
        abortActiveRequest();
    }
}

void WrightAgentChatPanel::handleSseBlock(const QByteArray& block) {
    for (const QByteArray& rawLine : block.split('\n')) {
        QByteArray line = rawLine;
        if (line.endsWith('\r')) {
            line.chop(1);
        }
        if (!line.startsWith("data:")) {
            continue;
        }
        const QByteArray payload = line.mid(5).trimmed();
        if (payload == "[DONE]") {
            streamDone_ = true;
            continue;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(payload);
        if (!doc.isObject()) {
            continue;
        }
        if (activeDialect_ == QLatin1String("anthropic")) {
            handleAnthropicEvent(doc.object());
        } else {
            handleOpenAiEvent(doc.object());
        }
    }
}

void WrightAgentChatPanel::handleOpenAiEvent(const QJsonObject& obj) {
    const QJsonArray choices = obj.value(QStringLiteral("choices")).toArray();
    if (choices.isEmpty()) {
        return;
    }
    const QJsonObject choice = choices.at(0).toObject();
    const QJsonObject delta = choice.value(QStringLiteral("delta")).toObject();
    const QString content = delta.value(QStringLiteral("content")).toString();
    if (!content.isEmpty()) {
        pendingAssistantText_ += content;
        transcript_->moveCursor(QTextCursor::End);
        transcript_->insertPlainText(content);
    }
    if (choice.value(QStringLiteral("finish_reason")).isString()) {
        streamDone_ = true;
    }
}

void WrightAgentChatPanel::handleAnthropicEvent(const QJsonObject& obj) {
    const QString type = obj.value(QStringLiteral("type")).toString();
    if (type == QLatin1String("content_block_delta")) {
        const QJsonObject delta = obj.value(QStringLiteral("delta")).toObject();
        const QString text = delta.value(QStringLiteral("text")).toString();
        if (!text.isEmpty()) {
            pendingAssistantText_ += text;
            transcript_->moveCursor(QTextCursor::End);
            transcript_->insertPlainText(text);
        }
    } else if (type == QLatin1String("message_stop")) {
        streamDone_ = true;
    }
}

void WrightAgentChatPanel::onStreamFinished() {
    if (!activeReply_) {
        return;
    }
    QNetworkReply* reply = activeReply_;
    activeReply_ = nullptr;
    const int httpStatus =
        reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QByteArray rest = reply->readAll();
    if (!rest.isEmpty()) {
        streamBuffer_ += rest;
        int sep = 0;
        while ((sep = streamBuffer_.indexOf("\n\n")) >= 0) {
            const QByteArray block = streamBuffer_.left(sep);
            streamBuffer_.remove(0, sep + 2);
            handleSseBlock(block);
        }
    }
    const QNetworkReply::NetworkError netError = reply->error();
    const QString netText = reply->errorString();
    reply->deleteLater();
    setBusy(false);

    if (netError != QNetworkReply::NoError && !streamDone_) {
        transcript_->appendPlainText(QString());
        appendTranscript(QStringLiteral("system"),
                         QStringLiteral("Request failed: %1").arg(netText));
    } else if (httpStatus >= 400) {
        const QString body = elideBytes(QString::fromUtf8(rest), kMaxErrorBodyBytes);
        appendTranscript(QStringLiteral("system"),
                         QStringLiteral("Provider returned HTTP %1: %2").arg(httpStatus).arg(body));
    } else if (!pendingAssistantText_.isEmpty()) {
        turns_.append(ChatTurn{QStringLiteral("assistant"), pendingAssistantText_});
        while (turns_.size() > kMaxTranscriptTurns) {
            turns_.removeFirst();
        }
    }
    transcript_->appendPlainText(QString());
    pendingAssistantText_.clear();
    streamBuffer_.clear();
}

void WrightAgentChatPanel::fetchModels() {
    if (!client_) {
        return;
    }
    const QString baseUrl = selectedBaseUrl();
    if (baseUrl.isEmpty()) {
        appendTranscript(QStringLiteral("system"), QStringLiteral("Set an endpoint first."));
        return;
    }
    QString secret;
    QString headerName;
    QString error;
    const bool haveCred = resolveCredential(secret, headerName, error);
    const int index = providerCombo_->currentIndex();
    const QString auth =
        (index >= 0 && index < providers_.size()) ? providers_[index].auth : QStringLiteral("bearer");
    const QString dialect =
        (index >= 0 && index < providers_.size()) ? providers_[index].dialect : QStringLiteral("openai");

    QNetworkRequest request(QUrl(
        baseUrl + (dialect == QLatin1String("anthropic") ? QStringLiteral("/v1/models")
                                                        : QStringLiteral("/models"))));
    if (haveCred) {
        if (auth == QLatin1String("anthropic_key")) {
            request.setRawHeader("x-api-key", secret.toUtf8());
            request.setRawHeader("anthropic-version", "2023-06-01");
        } else if (auth == QLatin1String("custom_header")) {
            const QString name = headerName.isEmpty() ? QStringLiteral("Authorization") : headerName;
            request.setRawHeader(name.toUtf8(), secret.toUtf8());
        } else if (auth != QLatin1String("none")) {
            request.setRawHeader("Authorization", QByteArray("Bearer ") + secret.toUtf8());
        }
    }
    secret.fill(QChar(u'\0'));
    QNetworkReply* reply = network()->get(request);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        const QByteArray body = reply->readAll();
        const int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        reply->deleteLater();
        if (httpStatus >= 400 || body.isEmpty()) {
            appendTranscript(QStringLiteral("system"),
                             QStringLiteral("Model list unavailable (HTTP %1).").arg(httpStatus));
            return;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(body);
        QStringList ids;
        for (const auto& value : doc.object().value(QStringLiteral("data")).toArray()) {
            const QString id = value.toObject().value(QStringLiteral("id")).toString();
            if (!id.isEmpty()) {
                ids << id;
            }
        }
        ids.sort();
        const QString current = modelCombo_->currentText();
        modelCombo_->clear();
        modelCombo_->addItems(ids);
        if (!current.isEmpty()) {
            modelCombo_->setCurrentText(current);
        } else {
            const QString preferred =
                wright::settings::Store::instance().stringValue(QStringLiteral("agents.defaultModel"));
            if (ids.contains(preferred)) {
                modelCombo_->setCurrentText(preferred);
            }
        }
        appendTranscript(QStringLiteral("system"),
                         QStringLiteral("%1 model(s) discovered.").arg(ids.size()));
    });
}

void WrightAgentChatPanel::openCredentialManager() {
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Agent credentials"));
    dialog.resize(520, 360);
    auto* layout = new QVBoxLayout(&dialog);

    auto* vaultRow = new QHBoxLayout();
    auto* passEdit = new QLineEdit(&dialog);
    passEdit->setEchoMode(QLineEdit::Password);
    passEdit->setPlaceholderText(QStringLiteral("Vault passphrase"));
    auto* unlockBtn = new QPushButton(QStringLiteral("Unlock"), &dialog);
    auto* lockBtn = new QPushButton(QStringLiteral("Lock"), &dialog);
    auto* vaultState = new QLabel(QStringLiteral("vault: ?"), &dialog);
    vaultRow->addWidget(passEdit, 1);
    vaultRow->addWidget(unlockBtn);
    vaultRow->addWidget(lockBtn);
    vaultRow->addWidget(vaultState);
    layout->addLayout(vaultRow);

    auto* providerCombo = new QComboBox(&dialog);
    for (const auto& p : providers_) {
        providerCombo->addItem(p.label.isEmpty() ? p.id : p.label);
    }
    auto* secretEdit = new QLineEdit(&dialog);
    secretEdit->setEchoMode(QLineEdit::Password);
    secretEdit->setPlaceholderText(QStringLiteral("API key or OAuth access token"));
    auto* headerEdit = new QLineEdit(&dialog);
    headerEdit->setPlaceholderText(QStringLiteral("Header name (custom endpoint only)"));
    auto* labelEdit = new QLineEdit(&dialog);
    labelEdit->setPlaceholderText(QStringLiteral("Label (default: main)"));
    auto* form = new QFormLayout();
    form->addRow(QStringLiteral("Provider"), providerCombo);
    form->addRow(QStringLiteral("Credential"), secretEdit);
    form->addRow(QStringLiteral("Header"), headerEdit);
    form->addRow(QStringLiteral("Label"), labelEdit);
    layout->addLayout(form);

    auto* buttons = new QHBoxLayout();
    auto* saveBtn = new QPushButton(QStringLiteral("Save"), &dialog);
    auto* removeBtn = new QPushButton(QStringLiteral("Remove"), &dialog);
    auto* closeBtn = new QPushButton(QStringLiteral("Close"), &dialog);
    buttons->addWidget(saveBtn);
    buttons->addWidget(removeBtn);
    buttons->addStretch(1);
    buttons->addWidget(closeBtn);
    layout->addLayout(buttons);
    auto* status = new QLabel(&dialog);
    layout->addWidget(status);

    const auto refresh = [this, vaultState, status]() {
        const auto st = client_ ? client_->agentVaultStatus() : wright::ipc::VaultStatusResult{};
        vaultState->setText(st.unlocked
                                ? QStringLiteral("vault: unlocked (%1)").arg(st.credentialCount)
                                : QStringLiteral("vault: locked"));
        if (!st.ok && !st.error.isEmpty()) {
            status->setText(st.error);
        }
    };
    refresh();

    connect(unlockBtn, &QPushButton::clicked, &dialog, [this, passEdit, status, refresh]() {
        if (!client_) {
            status->setText(QStringLiteral("Kernel client not attached."));
            return;
        }
        status->setText(QStringLiteral("Deriving key..."));
        const auto st = client_->agentVaultUnlock(passEdit->text());
        passEdit->clear();
        status->setText(st.ok ? QStringLiteral("Vault unlocked.")
                              : QStringLiteral("Unlock failed: %1").arg(st.error));
        refresh();
        refreshVaultStatus();
    });
    connect(lockBtn, &QPushButton::clicked, &dialog, [this, status, refresh]() {
        if (client_) {
            (void)client_->agentVaultLock();
        }
        status->setText(QStringLiteral("Vault locked."));
        refresh();
        refreshVaultStatus();
    });
    connect(saveBtn, &QPushButton::clicked, &dialog,
            [this, providerCombo, secretEdit, headerEdit, labelEdit, status, refresh]() {
                if (!client_) {
                    status->setText(QStringLiteral("Kernel client not attached."));
                    return;
                }
                const int idx = providerCombo->currentIndex();
                if (idx < 0 || idx >= providers_.size()) {
                    status->setText(QStringLiteral("No provider selected."));
                    return;
                }
                const QString label =
                    labelEdit->text().trimmed().isEmpty() ? QStringLiteral("main")
                                                          : labelEdit->text().trimmed();
                const auto res = client_->agentProviderSetCredential(
                    providers_[idx].id, secretEdit->text(), headerEdit->text().trimmed(), label);
                secretEdit->clear();
                status->setText(res.ok ? QStringLiteral("Credential saved.")
                                       : QStringLiteral("Save failed: %1").arg(res.error));
                refresh();
                refreshVaultStatus();
            });
    connect(removeBtn, &QPushButton::clicked, &dialog,
            [this, providerCombo, status, refresh]() {
                if (!client_) {
                    return;
                }
                const int idx = providerCombo->currentIndex();
                if (idx < 0 || idx >= providers_.size()) {
                    return;
                }
                const auto res = client_->agentProviderClearCredential(providers_[idx].id);
                status->setText(res.ok
                                    ? (res.removed ? QStringLiteral("Credential removed.")
                                                   : QStringLiteral("No credential stored."))
                                    : QStringLiteral("Remove failed: %1").arg(res.error));
                refresh();
                refreshVaultStatus();
            });
    connect(closeBtn, &QPushButton::clicked, &dialog, &QDialog::accept);
    dialog.exec();
}

}  // namespace wright::agents
