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
        val (repoUrl, branch) = detectGitRemoteAndBranch(File(basePath))
        val targetRepo = repoUrl.ifBlank { basePath }

        ProgressManager.getInstance().run(object : Task.Backgroundable(project, "Maximus Atlas VAPT Scan", true) {
            override fun run(indicator: ProgressIndicator) {
                indicator.isIndeterminate = true
                indicator.text = "Triggering code scan on ${settings.serverUrl}..."
                ApplicationManager.getApplication().invokeLater {
                    ToolWindowManager.getInstance(project).getToolWindow("Maximus Atlas Security")?.show(null)
                    VaptToolWindowFactory.setScanning(project)
                }
                try {
                    val scanId = VaptApiClient.triggerCodeScan(
                        settings.serverUrl.trimEnd('/'),
                        settings.ciApiKey,
                        targetRepo,
                        branch.ifBlank { "main" },
                        settings.scanTypes,
                        settings.gitToken
                    ) ?: throw RuntimeException("No scan_id returned from server.")

                    var findings: List<VaptFinding> = emptyList()
                    for (i in 1..120) {
                        if (indicator.isCanceled) break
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
                        Messages.showErrorDialog(project, "Scan failed: ${ex.message}", "Maximus Atlas VAPT")
                    }
                }
            }
        })
    }

    private fun detectGitRemoteAndBranch(dir: File): Pair<String, String> {
        fun runGit(vararg args: String): String {
            return try {
                val proc = ProcessBuilder(listOf("git") + args).directory(dir).redirectErrorStream(true).start()
                val out = proc.inputStream.bufferedReader().readText().trim()
                proc.waitFor()
                if (proc.exitValue() == 0) out else ""
            } catch (_: Exception) {
                ""
            }
        }
        return Pair(runGit("config", "--get", "remote.origin.url"), runGit("rev-parse", "--abbrev-ref", "HEAD"))
    }
    }
}
