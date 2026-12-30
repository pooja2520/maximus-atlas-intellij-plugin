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
        private val activeIndicators = java.util.concurrent.ConcurrentHashMap<Project, ProgressIndicator>()

        fun cancelScan(project: Project) {
            activeIndicators[project]?.cancel()
        }

        fun runScan(project: Project) {
        val settings = VaptSettingsState.instance
        val apiKey = settings.getApiKey()
        if (!settings.useLocalCli && (settings.serverUrl.isBlank() || apiKey.isBlank())) {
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
                activeIndicators[project] = indicator
                indicator.isIndeterminate = true
                indicator.text = "Packaging local project for ${settings.serverUrl}..."
                ApplicationManager.getApplication().invokeLater {
                    ToolWindowManager.getInstance(project).getToolWindow("Maximus Atlas Security")?.show(null)
                    VaptToolWindowFactory.setScanning(project)
                }
                var tempZip: File? = null
                try {
                    if (settings.useLocalCli) {
                        indicator.text = "Running local CLI scan..."
                        val findings = runLocalCliScan(File(basePath), settings.localCliCommand)
                        ApplicationManager.getApplication().invokeLater {
                            ToolWindowManager.getInstance(project).getToolWindow("Maximus Atlas Security")?.show(null)
                            VaptToolWindowFactory.updateFindings(project, findings)
                        }
                        return
                    }
                    val (zipFile, fileCount) = createProjectZip(File(basePath), settings.excludeSensitiveFiles)
                    tempZip = zipFile
                    indicator.text = "Uploading $fileCount files to ${settings.serverUrl}..."
                    val scanId = VaptApiClient.uploadProjectZip(
                        settings.serverUrl.trimEnd('/'),
                        apiKey,
                        tempZip,
                        project.name,
                        settings.scanTypes
                    ) ?: throw RuntimeException("No scan_id returned from server.")

                    var findings: List<VaptFinding> = emptyList()
                    var i = 0
                    val maxPolls = 600 // 30 minutes at 3s interval
                    var completed = false
                    while (!indicator.isCanceled && i < maxPolls) {
                        i++
                        indicator.text = "Scanning ($scanId)... checking status ($i)"
                        val st = VaptApiClient.pollScanStatus(settings.serverUrl.trimEnd('/'), apiKey, scanId)
                        val status = st.get("status")?.asString?.lowercase() ?: ""
                        if (status in listOf("done", "completed", "finished")) {
                            val resObj = VaptApiClient.fetchScanResult(settings.serverUrl.trimEnd('/'), apiKey, scanId)
                            findings = VaptApiClient.parseFindings(resObj)
                            completed = true
                            break
                        } else if (status in listOf("error", "failed", "partial")) {
                            throw RuntimeException(st.get("error")?.asString ?: "Scan $status on server.")
                        }
                        Thread.sleep(3000)
                    }
                    if (!completed && !indicator.isCanceled) {
                        throw RuntimeException("Scan timed out after 30 minutes.")
                    }
                    if (indicator.isCanceled) {
                        ApplicationManager.getApplication().invokeLater {
                            VaptToolWindowFactory.setError(project, "Scan cancelled by user.")
                        }
                        return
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
                    activeIndicators.remove(project, indicator)
                    tempZip?.delete()
                }
            }
        })
    }

    private fun createProjectZip(rootDir: File, excludeSensitive: Boolean): Pair<File, Int> {
        val ignoredDirs = setOf(".git", "node_modules", "target", "build", ".gradle", ".idea", "venv", ".venv", "__pycache__", "dist", "out")
        val sensitiveExts = setOf(".pem", ".key", ".p12", ".keystore", ".jks")
        val zipFile = File.createTempFile("vapt_project_", ".zip")
        var count = 0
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
                    if (!skip && excludeSensitive) {
                        val name = path.fileName.toString().lowercase()
                        if (name == ".env" || name.startsWith(".env.") || sensitiveExts.any { name.endsWith(it) }) {
                            skip = true
                        }
                    }
                    !skip && java.nio.file.Files.isRegularFile(path)
                }.forEach { filePath ->
                    val entryName = rootPath.relativize(filePath).toString().replace("\\", "/")
                    zos.putNextEntry(java.util.zip.ZipEntry(entryName))
                    java.nio.file.Files.copy(filePath, zos)
                    zos.closeEntry()
                    count++
                }
            }
        }
        return zipFile to count
    }

    private fun runLocalCliScan(rootDir: File, customCmd: String): List<VaptFinding> {
        val cmdParts = if (customCmd.isNotBlank()) {
            customCmd.trim().split(Regex("\\s+")).toMutableList()
        } else {
            val home = System.getProperty("user.home") ?: ""
            val candidates = listOf(
                File(rootDir, "vapt_local_cli.py") to "python3",
                File(rootDir, "ma_vapt/vapt_local_cli.py") to File(rootDir, "ma_vapt/venv/bin/python3").let { if (it.isFile) it.absolutePath else "python3" },
                File("/mnt/data/pooja_data/downloads/exploit/ma_masked_project_v1/ma_vapt/vapt_local_cli.py") to "/mnt/data/pooja_data/downloads/exploit/ma_masked_project_v1/ma_vapt/venv/bin/python3",
                File("$home/D_Drive/pooja_data/downloads/exploit/ma_masked_project_v1/ma_vapt/vapt_local_cli.py") to "$home/D_Drive/pooja_data/downloads/exploit/ma_masked_project_v1/ma_vapt/venv/bin/python3"
            )
            val found = candidates.firstOrNull { it.first.isFile }
            if (found != null) {
                val py = if (File(found.second).isFile) found.second else "python3"
                mutableListOf(py, found.first.absolutePath)
            } else {
                mutableListOf("python3", "vapt_local_cli.py")
            }
        }
        cmdParts.add(rootDir.absolutePath)
        cmdParts.add("--json")
        val proc = ProcessBuilder(cmdParts)
            .directory(rootDir)
            .redirectErrorStream(false)
            .start()
        val stdout = proc.inputStream.bufferedReader().readText()
        val stderr = proc.errorStream.bufferedReader().readText()
        val exitCode = proc.waitFor()
        if (exitCode != 0) {
            throw RuntimeException("Local CLI exited with $exitCode: $stderr")
        }
        val obj = com.google.gson.Gson().fromJson(stdout, com.google.gson.JsonObject::class.java)
            ?: throw RuntimeException("Local CLI returned empty output")
        return VaptApiClient.parseFindings(obj)
    }
    }
}
