package com.maximusatlas.vapt

import com.google.gson.Gson
import com.google.gson.JsonObject
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

data class DataflowStep(
    val file: String,
    val line: Int,
    val content: String = ""
)

data class VaptFinding(
    val title: String,
    val severity: String,
    val category: String,
    val file: String,
    val line: Int,
    val cve: String,
    val description: String,
    val remediation: String,
    val codeSnippet: String = "",
    val fixedVersion: String = "",
    val references: List<String> = emptyList(),
    val dataflowSteps: List<DataflowStep> = emptyList()
) {
    fun fingerprint(): String = "${category.lowercase()}|${title.lowercase()}|${file.trimStart('/', '\\').replace('\\', '/')}"
}

object VaptApiClient {
    private val http: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(15))
        .build()
    private val gson = Gson()

    fun testConnection(serverUrl: String, apiKey: String): Boolean {
        return try {
            val base = serverUrl.trimEnd('/')
            val req = HttpRequest.newBuilder()
                .uri(URI.create("$base/api/ci/code-scan/ping"))
                .header("X-API-Key", apiKey)
                .header("Authorization", "Bearer $apiKey")
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build()
            val resp = http.send(req, HttpResponse.BodyHandlers.ofString())
            resp.statusCode() in 200..299
        } catch (_: Exception) {
            false
        }
    }

    fun triggerCodeScan(
        serverUrl: String,
        apiKey: String,
        repoUrl: String,
        branch: String,
        scanTypes: String,
        gitToken: String = ""
    ): String? {
        val payload = mutableMapOf<String, Any>(
            "source" to repoUrl,
            "branch" to branch,
            "scan_types" to scanTypes.split(",").map { it.trim() }.filter { it.isNotEmpty() },
            "ci_tool" to "intellij",
            "api_key" to apiKey
        )
        if (gitToken.isNotBlank()) {
            payload["github_token"] = gitToken.trim()
        }
        val base = serverUrl.trimEnd('/')
        val req = HttpRequest.newBuilder()
            .uri(URI.create("$base/api/ci/code-scan/start"))
            .header("Content-Type", "application/json")
            .header("X-API-Key", apiKey)
            .header("Authorization", "Bearer $apiKey")
            .timeout(Duration.ofSeconds(30))
            .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(payload)))
            .build()
        val resp = http.send(req, HttpResponse.BodyHandlers.ofString())
        if (resp.statusCode() !in 200..299) {
            throw RuntimeException("Server returned HTTP ${resp.statusCode()}: ${resp.body()}")
        }
        val obj = gson.fromJson(resp.body(), JsonObject::class.java)
        return obj.get("job_id")?.asString ?: obj.get("scan_id")?.asString ?: obj.get("id")?.asString
    }

    fun uploadProjectZip(
        serverUrl: String,
        apiKey: String,
        zipFile: java.io.File,
        projectName: String,
        scanTypes: String
    ): String? {
        val boundary = "----MaximusAtlasBoundary${System.currentTimeMillis()}"
        val crlf = "\r\n"
        val out = java.io.ByteArrayOutputStream()

        fun writeField(name: String, value: String) {
            out.write("--$boundary$crlf".toByteArray())
            out.write("Content-Disposition: form-data; name=\"$name\"$crlf$crlf".toByteArray())
            out.write("$value$crlf".toByteArray())
        }

        writeField("project_name", projectName)
        writeField("scan_types", scanTypes)
        writeField("ci_tool", "intellij")

        out.write("--$boundary$crlf".toByteArray())
        out.write("Content-Disposition: form-data; name=\"file\"; filename=\"${zipFile.name}\"$crlf".toByteArray())
        out.write("Content-Type: application/zip$crlf$crlf".toByteArray())
        out.write(zipFile.readBytes())
        out.write("$crlf--$boundary--$crlf".toByteArray())

        val base = serverUrl.trimEnd('/')
        val req = HttpRequest.newBuilder()
            .uri(URI.create("$base/api/ci/code-scan/upload"))
            .header("Content-Type", "multipart/form-data; boundary=$boundary")
            .header("X-API-Key", apiKey)
            .header("Authorization", "Bearer $apiKey")
            .timeout(Duration.ofSeconds(120))
            .POST(HttpRequest.BodyPublishers.ofByteArray(out.toByteArray()))
            .build()
        val resp = http.send(req, HttpResponse.BodyHandlers.ofString())
        if (resp.statusCode() !in 200..299) {
            throw RuntimeException("Server returned HTTP ${resp.statusCode()}: ${resp.body()}")
        }
        val obj = gson.fromJson(resp.body(), JsonObject::class.java)
        return obj.get("job_id")?.asString ?: obj.get("scan_id")?.asString ?: obj.get("id")?.asString
    }

    fun pollScanStatus(serverUrl: String, apiKey: String, scanId: String): JsonObject {
        val base = serverUrl.trimEnd('/')
        val req = HttpRequest.newBuilder()
            .uri(URI.create("$base/api/ci/code-scan/status/$scanId"))
            .header("X-API-Key", apiKey)
            .header("Authorization", "Bearer $apiKey")
            .timeout(Duration.ofSeconds(15))
            .GET()
            .build()
        val resp = http.send(req, HttpResponse.BodyHandlers.ofString())
        if (resp.statusCode() !in 200..299) {
            throw RuntimeException("Status check failed with HTTP ${resp.statusCode()}: ${resp.body()}")
        }
        return gson.fromJson(resp.body(), JsonObject::class.java)
    }

    fun fetchScanResult(serverUrl: String, apiKey: String, scanId: String): JsonObject {
        val base = serverUrl.trimEnd('/')
        val req = HttpRequest.newBuilder()
            .uri(URI.create("$base/api/ci/code-scan/result/$scanId"))
            .header("X-API-Key", apiKey)
            .header("Authorization", "Bearer $apiKey")
            .timeout(Duration.ofSeconds(30))
            .GET()
            .build()
        val resp = http.send(req, HttpResponse.BodyHandlers.ofString())
        if (resp.statusCode() !in 200..299) {
            throw RuntimeException("Fetch result failed with HTTP ${resp.statusCode()}: ${resp.body()}")
        }
        return gson.fromJson(resp.body(), JsonObject::class.java)
    }

    fun parseFindings(resultObj: JsonObject): List<VaptFinding> {
        val out = mutableListOf<VaptFinding>()
        val sevOrder = mapOf("critical" to 0, "high" to 1, "medium" to 2, "low" to 3, "info" to 4)

        val groups = listOf(
            "findings" to null,
            "vulnerabilities" to null,
            "sast" to "SAST",
            "secrets" to "Secrets",
            "dependencies" to "SCA",
            "sca" to "SCA"
        )

        for ((key, defaultCat) in groups) {
            val arr = resultObj.getAsJsonArray(key) ?: continue
            for (el in arr) {
                if (!el.isJsonObject) continue
                val o = el.asJsonObject
                val secretMatch = o.get("match")?.asString ?: o.get("masked_secret")?.asString
                val rawTitle = o.get("title")?.asString
                    ?: o.get("rule_id")?.asString
                    ?: o.get("package")?.asString
                    ?: o.get("type")?.asString
                    ?: "Security Finding"
                val title = if (rawTitle.contains(".") && !rawTitle.contains(" ")) {
                    rawTitle.substringAfterLast(".")
                        .replace("-", " ")
                        .replace("_", " ")
                        .split(" ")
                        .filter { it.isNotBlank() }
                        .joinToString(" ") { it.replaceFirstChar { c -> c.uppercase() } }
                } else {
                    rawTitle
                }
                val desc = o.get("description")?.asString
                    ?: o.get("message")?.asString
                    ?: if (secretMatch != null) "Exposed Secret Match: $secretMatch" else ""
                val rem = o.get("remediation")?.asString
                    ?: o.get("fix")?.asString
                    ?: if (defaultCat == "Secrets") "Danger: Hardcoded secrets and API keys represent severe security liabilities. Revoke the exposed key immediately and store credentials securely using environment variables or a secret vault." else "Review and remediate."
                val fixedVer = o.get("fixed_version")?.asString ?: o.get("fixed_in")?.asString ?: ""
                val refs = mutableListOf<String>()
                o.getAsJsonArray("references")?.forEach { r ->
                    if (r.isJsonPrimitive) refs.add(r.asString)
                    else if (r.isJsonObject && r.asJsonObject.has("url")) refs.add(r.asJsonObject.get("url").asString)
                }
                out.add(
                    VaptFinding(
                        title = title,
                        severity = o.get("severity")?.asString ?: "Info",
                        category = defaultCat ?: o.get("category")?.asString ?: o.get("type")?.asString ?: "SAST",
                        file = o.get("file")?.asString ?: o.get("path")?.asString ?: o.get("manifest")?.asString ?: "",
                        line = o.get("line")?.asInt ?: 1,
                        cve = o.get("cve")?.asString ?: o.get("cve_id")?.asString ?: o.get("cwe")?.asString ?: "N/A",
                        description = desc,
                        remediation = rem,
                        codeSnippet = o.get("code_snippet")?.asString ?: o.get("snippet")?.asString ?: o.get("code")?.asString ?: o.get("match")?.asString ?: "",
                        fixedVersion = fixedVer,
                        references = refs
                    )
                )
            }
        }
        return out.sortedBy { sevOrder[it.severity.lowercase()] ?: 5 }
    }
}
