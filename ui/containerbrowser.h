#pragma once

#include <QDialog>
#include <QStringList>
#include <QLineEdit>
#include <QTreeView>
#include <QPlainTextEdit>
#include <QLabel>
#include <QDialogButtonBox>
#include <QModelIndex>
#include <QSplitter>
#include <QSet>

#include "binaryninjaapi.h"
#include "uitypes.h"

#include <vector>

class ContainerOpenRequest;
class ImagePreviewLabel;
class QTimer;

class ContainerTreeModel : public QAbstractItemModel
{
	Q_OBJECT

	struct Node
	{
		QString displayName;          // GetFileName() (or synthesized for root)
		QString type;                 // GetTransformName() or "Leaf"/"Root"
		QString breadcrumb;           // human-readable path "a ▸ b ▸ c"
		QStringList pathSegments;     // list of filenames from root to this node
		QString size;
		TransformContextRef ctx;
		Node* parent = nullptr;
		int row = 0;
		std::vector<std::unique_ptr<Node>> children;

		bool isFolder() const { return !ctx; }
	};

	TransformSessionRef m_session;
	std::unique_ptr<Node> m_root;
	QLocale m_locale;
	bool m_hasFolders = false;

	const Node* nodeFromIndex(const QModelIndex& index) const;
	static QString joinBreadcrumb(const QStringList& segments);
	static Node* appendNode(Node* parentNode, std::unique_ptr<Node> node);
	static void placeFoldersFirst(Node* node);
	void createChildren(Node* parentNode, const std::vector<TransformContextRef>& children, const QStringList& parentSegments = {});

public:
	enum Columns { ColName, ColType, ColSize, ColPath, ColCount };

	ContainerTreeModel(TransformSessionRef session, QObject* parent = nullptr);

	int columnCount(const QModelIndex& parent = {}) const override;
	QModelIndex index(int row, int column, const QModelIndex& parent = {}) const override;
	QModelIndex parent(const QModelIndex& child) const override;
	int rowCount(const QModelIndex& parent = {}) const override;
	QVariant data(const QModelIndex& index, int role) const override;
	QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
	Qt::ItemFlags flags(const QModelIndex& index) const override;

	QString getDisplayName(const QModelIndex& index) const;
	TransformContextRef getTransformContext(const QModelIndex& index) const;

	QStringList pathFor(const QModelIndex& index) const;
	void selectNode(const QModelIndex& index);
	void rebuild();
	bool hasFolders() const { return m_hasFolders; }

	// Sniffs the item's header bytes for a known image format (e.g. "PNG", "BMP").
	// Returns an empty string if the data isn't a recognized image.
	static QString detectImageFormat(TransformContextRef context);
};


class AllColumnsFilterProxyModel : public QSortFilterProxyModel
{
	Q_OBJECT

public:
	explicit AllColumnsFilterProxyModel(QObject* parent = nullptr);

	bool isFiltering() const { return !filterRegularExpression().pattern().isEmpty(); }

protected:
	bool filterAcceptsRow(int sourceRow, const QModelIndex& sourceParent) const override;
};


class BINARYNINJAUIAPI ContainerBrowser : public QDialog
{
	Q_OBJECT

	TransformSessionRef m_session;

	ContainerTreeModel* m_model;

	QLineEdit* m_filter = nullptr;
	QTimer* m_searchAfterTypingPause = nullptr;
	QTreeView* m_tree = nullptr;
	QSplitter* m_previewSplitter = nullptr;
	QPlainTextEdit* m_preview = nullptr;
	ImagePreviewLabel* m_imagePreview = nullptr;
	QSplitter* m_splitter = nullptr;
	QLabel* m_status = nullptr;
	QLabel* m_extractionStatus = nullptr;
	QDialogButtonBox* m_buttons = nullptr;
	AllColumnsFilterProxyModel* m_proxy = nullptr;

	QPushButton* m_openWithOptionsButton = nullptr;

	QStringList m_pendingSelectionPath;
	QSet<QString> m_expandedFolders;
	QStringList m_selectedPaths;
	int m_lastPreviewSize = 0;
	int m_dialogWidth = 0;
	bool m_openWithOptionsRequested = false;

	void connectSignals();
	void updatePreviewForIndex(const QModelIndex& proxyIndex);
	bool requiresPassword(TransformContextRef context);
	bool requiresExtraction(TransformContextRef context);
	void extractItem(TransformContextRef context);
	void processWithTreeFrozen(TransformContextRef context);
	void expandContainers(const QModelIndex& parent = {});
	void rememberExpandedFolders(const QModelIndex& parent = {});
	void applyFilterText();
	void expandMatchesUpToRowLimit();
	void exportItem(TransformContextRef context);
	void promptForPassword(TransformContextRef context, bool tryCachedPassword = false);
	void showContextMenu(const QPoint& position);
	static QString toHexDump(const QByteArray& data, int bytesPerLine = 16);
	static QString formatMetadata(BinaryNinja::Ref<BinaryNinja::Metadata> metadata, int indent = 0);
	QModelIndex findNodeByPath(const QStringList& path);
	QModelIndex findFirstVisibleFileOrFolder();
	QModelIndex findLeafByName(const QString& name);
	void selectNodeByPath(const QStringList& path);
	void selectLeafByName(const QString& name);

public:
	ContainerBrowser(TransformSessionRef session, QWidget* parent = nullptr);

	QStringList selectedPaths() const { return m_selectedPaths; }
	bool openWithOptionsRequested() const { return m_openWithOptionsRequested; }

	static std::vector<TransformContextRef> openContainerFile(const QString& path, bool forceShowDialog = false, bool* outOpenWithOptions = nullptr);

	// Show the container browser dialog for the given open request.
	// Returns the selected contexts, or empty if the user cancelled.
	static std::vector<TransformContextRef> showBrowser(ContainerOpenRequest& request, bool* outOpenWithOptions = nullptr);
};
