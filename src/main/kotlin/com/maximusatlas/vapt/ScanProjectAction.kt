package com.maximusatlas.vapt

import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.wm.ToolWindowManager
import java.io.File

class ScanProjectAction : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        runScan(project)
    }

    companion object {
        fun runScan(project: Project) {
        val settings = VaptSettingsState.instance
        if (settings.serverUrl.isBlank() || settings.ciApiKey.isBlank()) {
            Messages.showWarningDialog(
                project,
                "Please configure Server URL and ci_api_key in Settings -> Tools -> Maximus Atlas VAPT.",
                "Maximus Atlas VAPT"
            )
            return
        }

        val basePath = project.basePath ?: return

        ProgressManager.getInstance().run(object : Task.Backgroundable(project, "Maximus Atlas VAPT Scan", true) {
            override fun run(indicator: ProgressIndicator) {
                indicator.isIndeterminate = true
                indicator.text = "Packaging local project for ${settings.serverUrl}..."
                ApplicationManager.getApplication().invokeLater {
                    ToolWindowManager.getInstance(project).getToolWindow("Maximus Atlas Security")?.show(null)
                    VaptToolWindowFactory.setScanning(project)
                }
                var tempZip: File? = null
                try {
                    tempZip = createProjectZip(File(basePath))
                    indicator.text = "Uploading project to ${settings.serverUrl}..."
                    val scanId = VaptApiClient.uploadProjectZip(
                        settings.serverUrl.trimEnd('/'),
                        settings.ciApiKey,
                        tempZip,
                        project.name,
                        settings.scanTypes
                    ) ?: throw RuntimeException("No scan_id returned from server.")

                    var findings: List<VaptFinding> = emptyList()
                    var i = 0
                    while (!indicator.isCanceled) {
                        i++
                        indicator.text = "Scanning ($scanId)... checking status ($i)"
                        val st = VaptApiClient.pollScanStatus(settings.serverUrl.trimEnd('/'), settings.ciApiKey, scanId)
                        val status = st.get("status")?.asString?.lowercase() ?: ""
                        if (status in listOf("done", "completed", "finished")) {
                            val resObj = VaptApiClient.fetchScanResult(settings.serverUrl.trimEnd('/'), settings.ciApiKey, scanId)
                            findings = VaptApiClient.parseFindings(resObj)
                            break
                        } else if (status in listOf("error", "failed")) {
                            throw RuntimeException(st.get("error")?.asString ?: "Scan failed on server.")
                        }
                        Thread.sleep(3000)
                    }

                    ApplicationManager.getApplication().invokeLater {
                        ToolWindowManager.getInstance(project).getToolWindow("Maximus Atlas Security")?.show(null)
                        VaptToolWindowFactory.updateFindings(project, findings)
                    }
                } catch (ex: Exception) {
                    ApplicationManager.getApplication().invokeLater {
                        VaptToolWindowFactory.setError(project, ex.message ?: "Scan failed")
                        Messages.showErrorDialog(project, "Scan failed: ${ex.message}", "Maximus Atlas VAPT")
                    }
                } finally {
                    tempZip?.delete()
                }
            }
        })
    }

    private fun createProjectZip(rootDir: File): File {
        val ignoredDirs = setOf(".git", "node_modules", "target", "build", ".gradle", ".idea", "venv", ".venv", "__pycache__", "dist", "out")
        val zipFile = File.createTempFile("vapt_project_", ".zip")
        java.util.zip.ZipOutputStream(java.io.BufferedOutputStream(java.io.FileOutputStream(zipFile))).use { zos ->
            val rootPath = rootDir.toPath()
            java.nio.file.Files.walk(rootPath).use { paths ->
                paths.filter { path ->
                    val rel = rootPath.relativize(path)
                    var skip = false
                    for (part in rel) {
                        if (part.toString() in ignoredDirs) {
                            skip = true
                            break
                        }
                    }
                    !skip && java.nio.file.Files.isRegularFile(path)
                }.forEach { filePath ->
                    val entryName = rootPath.relativize(filePath).toString().replace("\\", "/")
                    zos.putNextEntry(java.util.zip.ZipEntry(entryName))
                    java.nio.file.Files.copy(filePath, zos)
                    zos.closeEntry()
                }
            }
        }
        return zipFile
    }
    }
}
