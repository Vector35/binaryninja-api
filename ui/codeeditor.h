#pragma once

#include <QPlainTextEdit>
#include "uicontext.h"

class CodeEditorLineNumbers;

/*! A reusable plain-text code editor with optional line numbers and indentation controls.
 *
 * Tab and Shift-Tab indent/unindent; Ctrl-Tab and Ctrl-Shift-Tab move keyboard focus.
 * Enter preserves leading whitespace. Editing never executes code or creates a scripting session.
 * Text, selection, read-only mode, and undo/redo use the inherited QPlainTextEdit API.
 * \ingroup uiapi
 */
class BINARYNINJAUIAPI CodeEditor : public QPlainTextEdit
{
	Q_OBJECT

	friend class CodeEditorLineNumbers;
	QWidget* m_lineNumbers;
	int m_indentWidth = 4;
	bool m_useTabs = false;
	bool m_lineNumbersVisible = true;
	bool m_highlightCurrentLine = true;

	int lineNumberWidth() const;
	void updateLineNumbers();
	void paintLineNumbers(QPaintEvent* event);
	void updateCurrentLine();
	int indentationColumn(const QString& text) const;
	void indentSelection(bool unindent);
	bool removeIndentation();
	void insertNewline();

public:
	explicit CodeEditor(QWidget* parent = nullptr);
	int indentationWidth() const { return m_indentWidth; }
	//! Sets the indentation width in columns; values below one are ignored.
	void setIndentationWidth(int width);
	bool usesTabs() const { return m_useTabs; }
	void setUsesTabs(bool useTabs) { m_useTabs = useTabs; }
	bool lineNumbersVisible() const { return m_lineNumbersVisible; }
	void setLineNumbersVisible(bool visible);
	bool highlightsCurrentLine() const { return m_highlightCurrentLine; }
	void setHighlightCurrentLine(bool highlight);
	//! Refreshes the configured Binary Ninja monospace font and editor metrics.
	void updateFonts();

protected:
	void keyPressEvent(QKeyEvent* event) override;
	void resizeEvent(QResizeEvent* event) override;
	void changeEvent(QEvent* event) override;
	void showEvent(QShowEvent* event) override;
};
