package com.maximusatlas.vapt

import com.intellij.openapi.options.Configurable
import com.intellij.openapi.ui.Messages
import com.intellij.util.ui.FormBuilder
import javax.swing.*

class VaptSettingsConfigurable : Configurable {
    private val serverUrlField = JTextField()
    private val apiKeyField = JPasswordField()
    private val gitTokenField = JPasswordField()
    private val scanTypesField = JTextField()
    private var mainPanel: JPanel? = null

    override fun getDisplayName(): String = "Maximus Atlas VAPT"

    override fun createComponent(): JComponent {
        val testBtn = JButton("Test Connection").apply {
            addActionListener {
                val url = serverUrlField.text.trim().trimEnd('/')
                val key = String(apiKeyField.password).trim()
                if (url.isEmpty() || key.isEmpty()) {
                    Messages.showWarningDialog("Please enter both Server URL and ci_api_key.", "Maximus Atlas VAPT")
                    return@addActionListener
                }
                val ok = VaptApiClient.testConnection(url, key)
                if (ok) {
                    Messages.showInfoMessage("Connected to Maximus Atlas VAPT Server!", "Connection Successful")
                } else {
                    Messages.showErrorDialog("Connection failed. Check Server URL and ci_api_key.", "Connection Failed")
                }
            }
        }

        mainPanel = FormBuilder.createFormBuilder()
            .addLabeledComponent("Server URL:", serverUrlField, 1, false)
            .addLabeledComponent("CI API Key (ci_api_key):", apiKeyField, 1, false)
            .addLabeledComponent("Git Token (Optional, Private Repos):", gitTokenField, 1, false)
            .addLabeledComponent("Scan Types (deps,sast,secrets):", scanTypesField, 1, false)
            .addComponent(testBtn, 1)
            .addComponentFillVertically(JPanel(), 0)
            .panel
        reset()
        return mainPanel!!
    }

    override fun isModified(): Boolean {
        val s = VaptSettingsState.instance
        return serverUrlField.text.trim() != s.serverUrl ||
            String(apiKeyField.password).trim() != s.ciApiKey ||
            String(gitTokenField.password).trim() != s.gitToken ||
            scanTypesField.text.trim() != s.scanTypes
    }

    override fun apply() {
        val s = VaptSettingsState.instance
        s.serverUrl = serverUrlField.text.trim().trimEnd('/')
        s.ciApiKey = String(apiKeyField.password).trim()
        s.gitToken = String(gitTokenField.password).trim()
        s.scanTypes = scanTypesField.text.trim().ifEmpty { "deps,sast,secrets" }
    }

    override fun reset() {
        val s = VaptSettingsState.instance
        serverUrlField.text = s.serverUrl
        apiKeyField.text = s.ciApiKey
        gitTokenField.text = s.gitToken
        scanTypesField.text = s.scanTypes
    }
}
