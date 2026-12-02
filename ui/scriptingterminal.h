#pragma once

#include <QPointer>
#include "scriptingconsole.h"

class CodeEditor;
class ScriptingTranscript;
class ScriptingInputAssistance;

// Command history and the editable draft have separate documents. Provider and
// session lifetimes are owned outside this widget.
class BINARYNINJAUIAPI ScriptingTerminal : public QWidget
{
	Q_OBJECT
	ScriptingConsole& m_console;
	ScriptingTranscript* m_transcript;
	CodeEditor* m_input;
	QPushButton* m_prompt;
	ScriptingInputAssistance* m_assistance;
	QPointer<QDialog> m_inputEditor;
	bool m_accepting = true;
	bool m_programInput = false;
	bool handleInputKey(QKeyEvent* event);
	void editInput();
	void showInputEditor(const QString& text, bool fromHistory = false);
	void resizeInput();
	void inputContextMenu(QContextMenuEvent* event);

public:
	explicit ScriptingTerminal(ScriptingConsole& console);
	QString input() const;
	void setInput(const QString& text);
	void beginCommand(const QString& text, const QString& origin);
	void appendOutput(const QString& text, const QColor& color);
	void finishCommand(const QString& status);
	void setInputState(bool accepting, bool programInput, bool continuation = false);
	void clearTranscript();
	void updateFonts();

Q_SIGNALS:
	void codeInputAvailabilityChanged(bool available);

protected:
	bool eventFilter(QObject* object, QEvent* event) override;
	void hideEvent(QHideEvent* event) override;
};
