package com.maximusatlas.vapt

import com.intellij.icons.AllIcons
import com.intellij.openapi.util.IconLoader
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.fileTypes.FileTypeManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.openapi.wm.ToolWindow
import com.intellij.openapi.wm.ToolWindowFactory
import com.intellij.ui.ColoredTreeCellRenderer
import com.intellij.ui.JBSplitter
import com.intellij.ui.SearchTextField
import com.intellij.ui.SimpleTextAttributes
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.content.ContentFactory
import com.intellij.ui.treeStructure.Tree
import java.awt.BorderLayout
import java.awt.Color
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Font
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.RenderingHints
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import javax.swing.JButton
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.JTabbedPane
import javax.swing.JTextArea
import javax.swing.JToggleButton
import javax.swing.JTree
import javax.swing.tree.DefaultMutableTreeNode
import javax.swing.tree.DefaultTreeModel
import javax.swing.tree.TreePath

class VaptToolWindowFactory : ToolWindowFactory {
    override fun createToolWindowContent(project: Project, toolWindow: ToolWindow) {
        val panel = VaptToolWindowPanel(project)
        panels[project] = panel
        lastFindings[project]?.let { panel.setFindings(it) }
        val content = ContentFactory.getInstance().createContent(panel, "", false)
        toolWindow.contentManager.addContent(content)
    }

    companion object {
        private val panels = ConcurrentHashMap<Project, VaptToolWindowPanel>()
        private val lastFindings = ConcurrentHashMap<Project, List<VaptFinding>>()

        fun updateFindings(project: Project, findings: List<VaptFinding>) {
            lastFindings[project] = findings
            panels[project]?.setFindings(findings)
            com.intellij.codeInsight.daemon.DaemonCodeAnalyzer.getInstance(project).restart()
        }

        fun getFindings(project: Project): List<VaptFinding> = lastFindings[project] ?: emptyList()

        fun setScanning(project: Project) {
            panels[project]?.showScanningState()
        }

        fun setError(project: Project, msg: String) {
            panels[project]?.showErrorState(msg)
        }
    }
}

private data class CategoryNodeData(val key: String, val label: String, val summary: String)
private data class FileNodeData(val filePath: String, val count: Int)

class VaptToolWindowPanel(private val project: Project) : JPanel(BorderLayout()) {
    private val rootNode = DefaultMutableTreeNode("Maximus Atlas Security")
    private val treeModel = DefaultTreeModel(rootNode)
    private val tree = Tree(treeModel).apply {
        isRootVisible = false
        showsRootHandles = true
    }

    private var currentHeaderColor: Color = Color(234, 179, 8)
    private var currentHeaderLetter: String = ""
    private val headerBadgeIcon = object : javax.swing.Icon {
        override fun getIconWidth() = 22
        override fun getIconHeight() = 22
        override fun paintIcon(c: java.awt.Component?, g: Graphics, x: Int, y: Int) {
            if (currentHeaderLetter.isEmpty()) return
            val g2 = g.create() as Graphics2D
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
            g2.color = currentHeaderColor
            g2.fillOval(x + 1, y + 1, 20, 20)
            g2.color = Color.WHITE
            g2.font = Font("SansSerif", Font.BOLD, 11)
            val fm = g2.fontMetrics
            val tx = x + 1 + (20 - fm.stringWidth(currentHeaderLetter)) / 2
            val ty = y + 1 + (20 + fm.ascent - fm.descent) / 2
            g2.drawString(currentHeaderLetter, tx, ty)
            g2.dispose()
        }
    }
    private val headerTitleLabel = javax.swing.JLabel("Please start scan to view vulnerabilities").apply {
        icon = headerBadgeIcon
        iconTextGap = 8
        font = Font("SansSerif", Font.BOLD, 14)
    }
    private val headerMetaPanel = JPanel(FlowLayout(FlowLayout.LEFT, 0, 0)).apply {
        isOpaque = false
    }
    private val rightHeaderPanel = JPanel(BorderLayout(0, 4)).apply {
        border = javax.swing.BorderFactory.createEmptyBorder(8, 10, 6, 10)
        add(headerTitleLabel, BorderLayout.NORTH)
        add(headerMetaPanel, BorderLayout.SOUTH)
    }
    private val fixAnalysisArea = JTextArea().apply {
        isEditable = false
        isOpaque = false
        lineWrap = true
        wrapStyleWord = true
        font = Font("SansSerif", Font.PLAIN, 13)
        border = javax.swing.BorderFactory.createEmptyBorder(10, 12, 10, 12)
        text = "Right-click project -> 'Scan with Maximus Atlas' to run SAST, SCA & Secrets scan."
    }
    private val dataFlowArea = JTextArea().apply {
        isEditable = false
        isOpaque = false
        lineWrap = true
        wrapStyleWord = true
        font = Font("Monospaced", Font.PLAIN, 13)
        border = javax.swing.BorderFactory.createEmptyBorder(10, 12, 10, 12)
        text = "Select an issue to view data flow & code snippet."
    }
    private val overviewArea = JTextArea().apply {
        isEditable = false
        isOpaque = false
        lineWrap = true
        wrapStyleWord = true
        font = Font("SansSerif", Font.PLAIN, 13)
        border = javax.swing.BorderFactory.createEmptyBorder(10, 12, 10, 12)
        text = "Select an issue to view OWASP Top 10 / CWE overview & best practices."
    }
    private val detailTabs = JTabbedPane().apply {
        isVisible = false
        addTab("FIX ANALYSIS", JBScrollPane(fixAnalysisArea).apply { border = javax.swing.BorderFactory.createEmptyBorder() })
        addTab("DATA FLOW", JBScrollPane(dataFlowArea).apply { border = javax.swing.BorderFactory.createEmptyBorder() })
        addTab("ISSUE OVERVIEW", JBScrollPane(overviewArea).apply { border = javax.swing.BorderFactory.createEmptyBorder() })
    }

    private var allFindings: List<VaptFinding> = emptyList()
    private val activeSeverities = mutableSetOf("critical", "high", "medium", "low", "info")
    private var searchQuery: String = ""
    private val sevCountLabels = mutableMapOf<String, javax.swing.JLabel>()

    init {
        tree.cellRenderer = object : ColoredTreeCellRenderer() {
            override fun customizeCellRenderer(
                tree: JTree,
                value: Any?,
                selected: Boolean,
                expanded: Boolean,
                leaf: Boolean,
                row: Int,
                hasFocus: Boolean
            ) {
                val node = value as? DefaultMutableTreeNode ?: return
                when (val obj = node.userObject) {
                    is CategoryNodeData -> {
                        icon = when (obj.key) {
                            "SCA" -> IconLoader.getIcon("/META-INF/icon_sca.svg", VaptToolWindowFactory::class.java)
                            "Secrets" -> IconLoader.getIcon("/META-INF/icon_secrets.svg", VaptToolWindowFactory::class.java)
                            else -> IconLoader.getIcon("/META-INF/icon_sast.svg", VaptToolWindowFactory::class.java)
                        }
                        append(obj.label, SimpleTextAttributes.REGULAR_BOLD_ATTRIBUTES)
                        append("  - ${obj.summary}", SimpleTextAttributes.GRAYED_ATTRIBUTES)
                    }
                    is FileNodeData -> {
                        icon = FileTypeManager.getInstance().getFileTypeByFileName(File(obj.filePath).name).icon ?: AllIcons.FileTypes.Any_type
                        append(obj.filePath, SimpleTextAttributes.REGULAR_ATTRIBUTES)
                        append("   (${obj.count} issues)", SimpleTextAttributes.GRAYED_ATTRIBUTES)
                    }
                    is VaptFinding -> {
                        icon = when (obj.severity.lowercase()) {
                            "critical", "high" -> AllIcons.General.Error
                            "medium" -> AllIcons.General.Warning
                            else -> AllIcons.General.Information
                        }
                        val sevColor = when (obj.severity.lowercase()) {
                            "critical" -> Color(220, 53, 69)
                            "high" -> Color(253, 126, 20)
                            "medium" -> Color(255, 193, 7)
                            "low" -> Color(59, 130, 246)
                            else -> Color(156, 163, 175)
                        }
                        append("[${obj.severity.uppercase()}] ", SimpleTextAttributes(SimpleTextAttributes.STYLE_BOLD, sevColor))
                        append(obj.title, SimpleTextAttributes.REGULAR_ATTRIBUTES)
                        append("  [${obj.line}]", SimpleTextAttributes.GRAYED_ATTRIBUTES)
                    }
                    else -> append(obj?.toString() ?: "")
                }
            }
        }

        tree.addTreeSelectionListener {
            val node = tree.lastSelectedPathComponent as? DefaultMutableTreeNode ?: return@addTreeSelectionListener
            val f = node.userObject as? VaptFinding ?: return@addTreeSelectionListener
            showFindingDetails(f)
            jumpToFile(f.file, f.line)
        }

        val leftBtns = JPanel(FlowLayout(FlowLayout.LEFT, 4, 4)).apply {
            isOpaque = false
            add(javax.swing.JLabel("Severity:"))
            val sevDefs = listOf(
                Triple("C", "critical", Color(220, 53, 69)),
                Triple("H", "high", Color(253, 126, 20)),
                Triple("M", "medium", Color(234, 179, 8)),
                Triple("L", "low", Color(139, 92, 246)),
                Triple("I", "info", Color(107, 114, 128))
            )
            for ((shortLabel, sevKey, col) in sevDefs) {
                val btn = object : JToggleButton(shortLabel, true) {
                    override fun paintComponent(g: Graphics) {
                        val g2 = g.create() as Graphics2D
                        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
                        g2.color = if (isSelected) col else Color(75, 85, 99)
                        g2.fillOval(1, 1, width - 2, height - 2)
                        g2.color = Color.WHITE
                        g2.font = Font("SansSerif", Font.BOLD, 10)
                        val fm = g2.fontMetrics
                        val x = (width - fm.stringWidth(text)) / 2
                        val y = (height + fm.ascent - fm.descent) / 2
                        g2.drawString(text, x, y)
                        g2.dispose()
                    }
                }.apply {
                    preferredSize = Dimension(20, 20)
                    minimumSize = Dimension(20, 20)
                    maximumSize = Dimension(20, 20)
                    isBorderPainted = false
                    isContentAreaFilled = false
                    isFocusPainted = false
                    toolTipText = "Toggle ${sevKey.replaceFirstChar { it.uppercase() }}"
                    addActionListener {
                        if (isSelected) activeSeverities.add(sevKey) else activeSeverities.remove(sevKey)
                        repaint()
                        rebuildTree()
                    }
                }
                add(btn)
                val cntLbl = javax.swing.JLabel("0").apply {
                    foreground = Color(156, 163, 175)
                    font = Font("SansSerif", Font.BOLD, 11)
                    border = javax.swing.BorderFactory.createEmptyBorder(0, 0, 0, 4)
                }
                sevCountLabels[sevKey] = cntLbl
                add(cntLbl)
            }
        }

        val searchField = SearchTextField(false).apply {
            isVisible = false
            preferredSize = Dimension(180, 24)
            textEditor.emptyText.text = "Search file, rule, CVE..."
            addDocumentListener(object : com.intellij.ui.DocumentAdapter() {
                override fun textChanged(e: javax.swing.event.DocumentEvent) {
                    searchQuery = text.trim().lowercase()
                    rebuildTree()
                }
            })
        }

        val searchIconBtn = JButton(AllIcons.Actions.Search).apply {
            preferredSize = Dimension(24, 24)
            isBorderPainted = false
            isContentAreaFilled = false
            toolTipText = "Search findings"
            addActionListener {
                searchField.isVisible = !searchField.isVisible
                if (searchField.isVisible) searchField.requestFocusInWindow() else {
                    searchField.text = ""
                    searchQuery = ""
                    rebuildTree()
                }
                revalidate()
            }
        }

        val filterIconBtn = JButton(AllIcons.General.Filter).apply {
            preferredSize = Dimension(24, 24)
            isBorderPainted = false
            isContentAreaFilled = false
            toolTipText = "Filter options"
            addActionListener {
                val menu = JPopupMenu()
                menu.add("Show All Severities").addActionListener {
                    activeSeverities.addAll(listOf("critical", "high", "medium", "low", "info"))
                    leftBtns.components.filterIsInstance<JToggleButton>().forEach { it.isSelected = true; it.repaint() }
                    rebuildTree()
                }
                menu.add("Critical & High Only").addActionListener {
                    activeSeverities.clear()
                    activeSeverities.addAll(listOf("critical", "high"))
                    leftBtns.components.filterIsInstance<JToggleButton>().forEach {
                        it.isSelected = it.text in listOf("C", "H")
                        it.repaint()
                    }
                    rebuildTree()
                }
                menu.show(this, 0, height)
            }
        }

        val rightIcons = JPanel(FlowLayout(FlowLayout.RIGHT, 2, 2)).apply {
            isOpaque = false
            add(searchField)
            add(searchIconBtn)
            add(filterIconBtn)
        }

        val filterBar = JPanel(BorderLayout()).apply {
            add(leftBtns, BorderLayout.WEST)
            add(rightIcons, BorderLayout.EAST)
        }

        val leftPanel = JPanel(BorderLayout()).apply {
            add(filterBar, BorderLayout.NORTH)
            add(JBScrollPane(tree), BorderLayout.CENTER)
        }

        val rightPanel = JPanel(BorderLayout()).apply {
            add(rightHeaderPanel, BorderLayout.NORTH)
            add(detailTabs, BorderLayout.CENTER)
        }

        val verticalToolbar = JPanel().apply {
            layout = javax.swing.BoxLayout(this, javax.swing.BoxLayout.Y_AXIS)
            border = javax.swing.BorderFactory.createEmptyBorder(4, 2, 4, 2)
            fun tbBtn(icon: javax.swing.Icon, tip: String, onClick: () -> Unit) = JButton(icon).apply {
                preferredSize = Dimension(28, 28)
                maximumSize = Dimension(28, 28)
                isBorderPainted = false
                isContentAreaFilled = false
                isFocusPainted = false
                toolTipText = tip
                addActionListener { onClick() }
            }
            add(tbBtn(AllIcons.Actions.Execute, "Run Scan") {
                ScanProjectAction.runScan(project)
            })
            add(tbBtn(AllIcons.Actions.Suspend, "Stop / Reset View") {
                ScanProjectAction.cancelScan(project)
                detailTabs.isVisible = false
                headerTitleLabel.text = "Scan stopped"
                headerMetaPanel.removeAll()
                headerMetaPanel.revalidate()
                headerMetaPanel.repaint()
            })
            add(tbBtn(AllIcons.Actions.GC, "Clear Results") {
                allFindings = emptyList()
                sevCountLabels.values.forEach { it.text = "0" }
                detailTabs.isVisible = false
                currentHeaderLetter = ""
                headerTitleLabel.text = "Please start scan to view vulnerabilities"
                headerTitleLabel.repaint()
                headerMetaPanel.removeAll()
                headerMetaPanel.revalidate()
                headerMetaPanel.repaint()
                rootNode.removeAllChildren()
                treeModel.reload()
            })
            add(tbBtn(AllIcons.General.Settings, "Maximus Atlas Settings") {
                com.intellij.openapi.options.ShowSettingsUtil.getInstance()
                    .showSettingsDialog(project, VaptSettingsConfigurable::class.java)
            })
        }
        add(verticalToolbar, BorderLayout.WEST)

        val splitter = JBSplitter(false, 0.58f).apply {
            firstComponent = leftPanel
            secondComponent = rightPanel
        }
        add(splitter, BorderLayout.CENTER)
    }

    fun showScanningState() {
        detailTabs.isVisible = false
        headerTitleLabel.text = "Scanning project for vulnerabilities..."
        headerMetaPanel.removeAll()
        headerMetaPanel.add(javax.swing.JLabel("Please wait while Maximus Atlas analyzes your repository.").apply {
            foreground = Color(156, 163, 175)
        })
        headerMetaPanel.revalidate()
        headerMetaPanel.repaint()
        rootNode.removeAllChildren()
        rootNode.add(DefaultMutableTreeNode(CategoryNodeData("SCA", "Open Source (SCA)", "Scanning...")))
        rootNode.add(DefaultMutableTreeNode(CategoryNodeData("SAST", "Code Security (SAST)", "Scanning...")))
        rootNode.add(DefaultMutableTreeNode(CategoryNodeData("Secrets", "Secrets", "Scanning...")))
        treeModel.reload()
        tree.expandPath(TreePath(rootNode.path))
    }

    fun showErrorState(msg: String) {
        detailTabs.isVisible = false
        currentHeaderLetter = ""
        headerTitleLabel.text = "Scan failed"
        headerTitleLabel.repaint()
        headerMetaPanel.removeAll()
        headerMetaPanel.add(javax.swing.JLabel(msg).apply {
            foreground = Color(248, 113, 113)
        })
        headerMetaPanel.revalidate()
        headerMetaPanel.repaint()
        rootNode.removeAllChildren()
        treeModel.reload()
    }

    fun setFindings(findings: List<VaptFinding>) {
        allFindings = findings
        for ((sevKey, lbl) in sevCountLabels) {
            lbl.text = findings.count { it.severity.equals(sevKey, true) }.toString()
        }
        if (findings.isNotEmpty()) {
            detailTabs.isVisible = false
            currentHeaderLetter = ""
            headerTitleLabel.text = "Select an issue to view details"
            headerTitleLabel.repaint()
            headerMetaPanel.removeAll()
            headerMetaPanel.revalidate()
            headerMetaPanel.repaint()
        }
        rebuildTree()
    }

    private fun rebuildTree() {
        rootNode.removeAllChildren()
        val findings = allFindings.filter { f ->
            f.severity.lowercase() in activeSeverities &&
                (searchQuery.isEmpty() ||
                    f.title.lowercase().contains(searchQuery) ||
                    f.file.lowercase().contains(searchQuery) ||
                    f.cve.lowercase().contains(searchQuery))
        }
        if (allFindings.isEmpty()) {
            fixAnalysisArea.text = "No vulnerabilities found!"
            dataFlowArea.text = ""
            overviewArea.text = ""
            treeModel.reload()
            return
        }

        val catOrder = listOf("SCA" to "Open Source (SCA)", "SAST" to "Code Security (SAST)", "Secrets" to "Secrets")
        val groupedByCat = findings.groupBy {
            when {
                it.category.equals("SCA", true) || it.category.contains("dep", true) -> "SCA"
                it.category.equals("Secrets", true) || it.category.contains("secret", true) -> "Secrets"
                else -> "SAST"
            }
        }

        for ((catKey, catLabel) in catOrder) {
            val catFindings = groupedByCat[catKey] ?: emptyList()
            val counts = listOf("critical", "high", "medium", "low", "info")
                .mapNotNull { s ->
                    val c = catFindings.count { it.severity.equals(s, true) }
                    if (c > 0) "$c $s" else null
                }
                .joinToString(", ")
            val summary = "${catFindings.size} issues" + if (counts.isNotEmpty()) ": $counts" else ""
            val catNode = DefaultMutableTreeNode(CategoryNodeData(catKey, catLabel, summary))
            val byFile = catFindings.groupBy { it.file.ifBlank { "General" } }
            for ((filePath, fileFindings) in byFile) {
                val fileNode = DefaultMutableTreeNode(FileNodeData(filePath, fileFindings.size))
                for (f in fileFindings) {
                    fileNode.add(DefaultMutableTreeNode(f))
                }
                catNode.add(fileNode)
            }
            rootNode.add(catNode)
        }

        treeModel.reload()
        tree.expandPath(TreePath(rootNode.path))
        var i = 0
        while (i < tree.rowCount) {
            tree.expandRow(i)
            i++
        }
        tree.revalidate()
        tree.repaint()
    }

    private fun showFindingDetails(f: VaptFinding) {
        detailTabs.isVisible = true
        currentHeaderLetter = f.severity.uppercase().take(1)
        currentHeaderColor = when (f.severity.lowercase()) {
            "critical" -> Color(220, 53, 69)
            "high" -> Color(253, 126, 20)
            "medium" -> Color(234, 179, 8)
            "low" -> Color(139, 92, 246)
            else -> Color(107, 114, 128)
        }
        headerTitleLabel.text = f.title
        headerTitleLabel.repaint()

        headerMetaPanel.removeAll()
        val linkBlue = Color(96, 165, 250)
        val mutedGray = Color(156, 163, 175)
        fun metaLbl(txt: String, col: Color = mutedGray) = javax.swing.JLabel(txt).apply {
            foreground = col
            font = Font("SansSerif", Font.PLAIN, 12)
        }
        headerMetaPanel.add(metaLbl("Issue   Position line: "))
        headerMetaPanel.add(metaLbl("${f.line}", linkBlue).apply {
            cursor = java.awt.Cursor.getPredefinedCursor(java.awt.Cursor.HAND_CURSOR)
            addMouseListener(object : java.awt.event.MouseAdapter() {
                override fun mouseClicked(e: java.awt.event.MouseEvent?) = jumpToFile(f.file, f.line)
            })
        })
        headerMetaPanel.add(metaLbl("   |   Category: ${f.category}   |   "))
        val cweId = Regex("CWE-(\\d+)").find(f.cve)?.groupValues?.getOrNull(1)
        headerMetaPanel.add(metaLbl(f.cve, linkBlue).apply {
            if (cweId != null) {
                cursor = java.awt.Cursor.getPredefinedCursor(java.awt.Cursor.HAND_CURSOR)
                addMouseListener(object : java.awt.event.MouseAdapter() {
                    override fun mouseClicked(e: java.awt.event.MouseEvent?) {
                        com.intellij.ide.BrowserUtil.browse("https://cwe.mitre.org/data/definitions/$cweId.html")
                    }
                })
            }
        })
        headerMetaPanel.add(metaLbl("   |   "))
        headerMetaPanel.add(metaLbl("Learn about this issue type ↗", linkBlue).apply {
            cursor = java.awt.Cursor.getPredefinedCursor(java.awt.Cursor.HAND_CURSOR)
            addMouseListener(object : java.awt.event.MouseAdapter() {
                override fun mouseClicked(e: java.awt.event.MouseEvent?) {
                    detailTabs.selectedIndex = 2
                }
            })
        })
        headerMetaPanel.revalidate()
        headerMetaPanel.repaint()

        val cweFixHint = when (cweId) {
            "89" -> "Use parameterized queries / PreparedStatement instead of string concatenation in SQL."
            "79" -> "Encode/escape untrusted output and use context-aware templating or CSP."
            "78" -> "Avoid shell execution with user input; use ProcessBuilder with fixed argument arrays."
            "22" -> "Canonicalize file paths and validate they stay within the intended base directory."
            "326", "327" -> "Use strong authenticated encryption such as AES/GCM/NoPadding instead of CBC/DES."
            "1357" -> "Pin GitHub Actions to a full 40-character commit SHA instead of a mutable tag."
            else -> ""
        }
        val isGenericRem = f.remediation.startsWith("Review the rule description", ignoreCase = true)
        fixAnalysisArea.text = buildString {
            appendLine("Location: ${f.file}:${f.line}")
            appendLine()
            if (isGenericRem && f.description.isNotBlank()) {
                appendLine(f.description)
                if (cweFixHint.isNotBlank()) {
                    appendLine()
                    appendLine("Recommended Fix:")
                    appendLine(cweFixHint)
                }
            } else {
                appendLine(f.remediation)
            }
        }
        fixAnalysisArea.caretPosition = 0

        dataFlowArea.text = buildString {
            appendLine("DATA FLOW - 1 STEP")
            appendLine("File: ${f.file}")
            appendLine()
            if (f.codeSnippet.isNotBlank()) {
                appendLine("${f.line}   ${f.codeSnippet}")
            } else {
                appendLine("Line ${f.line}: Click this issue to inspect the exact line in the editor.")
            }
        }
        dataFlowArea.caretPosition = 0

        overviewArea.text = buildString {
            appendLine("DETAILS")
            appendLine(f.description.ifBlank { "No additional description." })
            appendLine()
            appendLine("BEST PRACTICES FOR PREVENTION")
            appendLine("• Validate and sanitize all untrusted user inputs.")
            appendLine("• Use parameterized queries / safe APIs instead of dynamic concatenation.")
            appendLine("• Follow OWASP Top 10 & CWE (${f.cve}) secure coding guidelines.")
        }
        overviewArea.caretPosition = 0
    }

    private fun jumpToFile(relPath: String, line: Int) {
        val base = project.basePath ?: return
        if (relPath.isBlank()) return
        var target = File(base, relPath.trimStart('/', '\\'))
        if (!target.exists()) {
            val fileName = File(relPath).name
            target = File(base).walkTopDown()
                .onEnter { it.name !in setOf(".git", "node_modules", "target", "build", ".gradle", ".idea") }
                .firstOrNull { it.isFile && it.name == fileName } ?: return
        }
        val vf = LocalFileSystem.getInstance().refreshAndFindFileByIoFile(target) ?: return
        OpenFileDescriptor(project, vf, (line - 1).coerceAtLeast(0), 0).navigate(true)
    }
}
