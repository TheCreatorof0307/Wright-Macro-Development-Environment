#pragma once

#include <QKeySequence>
#include <QString>
#include <QStringList>

namespace wright::ui {

/// Split a reserved-chord list without corrupting the comma key itself.
/// `Ctrl+,` ends in a key named comma; the comma *after* it is a delimiter.
/// Semicolon is accepted as an unambiguous delimiter too.
inline QStringList parseReservedChords(const QString& raw) {
    QStringList chords;
    const QString s = raw.trimmed();
    int i = 0;
    const int n = static_cast<int>(s.size());
    const auto skipSpace = [&]() {
        while (i < n && s.at(i).isSpace()) ++i;
    };
    const auto isModifier = [](const QString& token) {
        return token.compare(QStringLiteral("Ctrl"), Qt::CaseInsensitive) == 0
            || token.compare(QStringLiteral("Control"), Qt::CaseInsensitive) == 0
            || token.compare(QStringLiteral("Alt"), Qt::CaseInsensitive) == 0
            || token.compare(QStringLiteral("Shift"), Qt::CaseInsensitive) == 0
            || token.compare(QStringLiteral("Meta"), Qt::CaseInsensitive) == 0
            || token.compare(QStringLiteral("Super"), Qt::CaseInsensitive) == 0
            || token.compare(QStringLiteral("Win"), Qt::CaseInsensitive) == 0;
    };
    while (i < n) {
        skipSpace();
        while (i < n && (s.at(i) == QLatin1Char(',') || s.at(i) == QLatin1Char(';'))) ++i;
        skipSpace();
        if (i >= n) break;
        QString field;
        // Consume leading modifier tokens, each terminated by '+'.
        while (i < n) {
            int j = i;
            while (j < n && (s.at(j).isLetter() || s.at(j).isDigit() || s.at(j) == QLatin1Char('#'))) ++j;
            if (j > i && j < n && s.at(j) == QLatin1Char('+') && isModifier(s.mid(i, j - i))) {
                const QString mod = s.mid(i, j - i);
                field += mod.compare(QStringLiteral("Control"), Qt::CaseInsensitive) == 0
                             ? QStringLiteral("Ctrl")
                             : (mod.compare(QStringLiteral("Super"), Qt::CaseInsensitive) == 0 ||
                                mod.compare(QStringLiteral("Win"), Qt::CaseInsensitive) == 0)
                                   ? QStringLiteral("Meta")
                                   : mod;
                field += QLatin1Char('+');
                i = j + 1;
            } else {
                break;
            }
        }
        if (i >= n) {
            chords << field;
            break;
        }
        const int keyStart = i;
        // The key is one character (including ',' or ';') or a key name.
        if (s.at(i) == QLatin1Char(',') || s.at(i) == QLatin1Char(';')) {
            ++i;
        } else {
            while (i < n && s.at(i) != QLatin1Char(',') && s.at(i) != QLatin1Char(';') && !s.at(i).isSpace()) ++i;
        }
        chords << field + s.mid(keyStart, i - keyStart).trimmed();
    }
    return chords;
}

inline QString chordCanonical(const QString& chord) {
    return QKeySequence(chord, QKeySequence::PortableText).toString(QKeySequence::PortableText);
}

}  // namespace wright::ui
