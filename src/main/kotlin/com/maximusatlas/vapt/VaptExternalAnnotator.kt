package com.maximusatlas.vapt

import com.intellij.lang.annotation.AnnotationHolder
import com.intellij.lang.annotation.ExternalAnnotator
import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.openapi.editor.Editor
import com.intellij.openapi.editor.markup.GutterIconRenderer
import com.intellij.openapi.util.TextRange
import com.intellij.psi.PsiDocumentManager
import com.intellij.psi.PsiFile
import java.awt.Color
import java.awt.Component
import java.awt.Font
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.RenderingHints
import javax.swing.Icon

class VaptExternalAnnotator : ExternalAnnotator<List<VaptFinding>, List<VaptFinding>>() {
    override fun collectInformation(file: PsiFile, editor: Editor, hasErrors: Boolean): List<VaptFinding>? {
        val project = file.project
        val basePath = project.basePath ?: return null
        val vf = file.virtualFile ?: return null
        val relPath = vf.path.removePrefix(basePath).trimStart('/', '\\').replace('\\', '/')
        val all = VaptToolWindowFactory.getFindings(project)
        if (all.isEmpty()) return null
        return all.filter { it.file.trimStart('/', '\\').replace('\\', '/') == relPath }
    }

    override fun doAnnotate(collectedInfo: List<VaptFinding>?): List<VaptFinding>? = collectedInfo

    override fun apply(file: PsiFile, annotationResult: List<VaptFinding>?, holder: AnnotationHolder) {
        if (annotationResult.isNullOrEmpty()) return
        val doc = PsiDocumentManager.getInstance(file.project).getDocument(file) ?: return
        for (f in annotationResult) {
            val lineIdx = (f.line - 1).coerceIn(0, (doc.lineCount - 1).coerceAtLeast(0))
            val start = doc.getLineStartOffset(lineIdx)
            val end = doc.getLineEndOffset(lineIdx)
            if (start >= end) continue

            val sev = when (f.severity.lowercase()) {
                "critical", "high" -> HighlightSeverity.ERROR
                "medium" -> HighlightSeverity.WARNING
                else -> HighlightSeverity.WEAK_WARNING
            }
            val letter = f.severity.uppercase().take(1).ifBlank { "I" }
            val color = when (f.severity.lowercase()) {
                "critical" -> Color(220, 53, 69)
                "high" -> Color(253, 126, 20)
                "medium" -> Color(234, 179, 8)
                "low" -> Color(139, 92, 246)
                else -> Color(107, 114, 128)
            }
            val tooltip = "[${f.severity.uppercase()}] ${f.title} (${f.cve})"
            holder.newAnnotation(sev, tooltip)
                .range(TextRange(start, end))
                .gutterIconRenderer(object : GutterIconRenderer() {
                    override fun getIcon(): Icon = object : Icon {
                        override fun getIconWidth() = 14
                        override fun getIconHeight() = 14
                        override fun paintIcon(c: Component?, g: Graphics, x: Int, y: Int) {
                            val g2 = g.create() as Graphics2D
                            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
                            g2.color = color
                            g2.fillOval(x + 1, y + 1, 12, 12)
                            g2.color = Color.WHITE
                            g2.font = Font("SansSerif", Font.BOLD, 9)
                            val fm = g2.fontMetrics
                            g2.drawString(letter, x + 1 + (12 - fm.stringWidth(letter)) / 2, y + 1 + (12 + fm.ascent - fm.descent) / 2)
                            g2.dispose()
                        }
                    }
                    override fun getTooltipText(): String = tooltip
                    override fun equals(other: Any?): Boolean = other === this
                    override fun hashCode(): Int = System.identityHashCode(this)
                })
                .create()
        }
    }
}
