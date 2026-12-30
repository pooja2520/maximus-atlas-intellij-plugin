package com.maximusatlas.vapt

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.options.Configurable
import com.intellij.openapi.ui.Messages
import com.intellij.util.ui.FormBuilder
import javax.swing.*

class VaptSettingsConfigurable : Configurable {
    private val serverUrlField = JTextField()
    private val apiKeyField = JPasswordField()
    private val scanTypesField = JTextField()
    private val excludeSensitiveCheck = JCheckBox("Exclude .env and sensitive key files from zip upload")
    private val useLocalCliCheck = JCheckBox("Use Local CLI (fast local scan, no zip upload)")
    private val localCliCommandField = JTextField()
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
                isEnabled = false
                ApplicationManager.getApplication().executeOnPooledThread {
                    val ok = VaptApiClient.testConnection(url, key)
                    ApplicationManager.getApplication().invokeLater {
                        isEnabled = true
                        if (ok) {
                            Messages.showInfoMessage("Connected to Maximus Atlas VAPT Server!", "Connection Successful")
                        } else {
                            Messages.showErrorDialog("Connection failed. Check Server URL and ci_api_key.", "Connection Failed")
                        }
                    }
                }
            }
        }

        mainPanel = FormBuilder.createFormBuilder()
            .addLabeledComponent("Server URL:", serverUrlField, 1, false)
            .addLabeledComponent("CI API Key (ci_api_key):", apiKeyField, 1, false)
            .addLabeledComponent("Scan Types (deps,sast,secrets):", scanTypesField, 1, false)
            .addComponent(excludeSensitiveCheck, 1)
            .addComponent(useLocalCliCheck, 1)
            .addLabeledComponent("Local CLI Command (optional):", localCliCommandField, 1, false)
            .addComponent(testBtn, 1)
            .addComponentFillVertically(JPanel(), 0)
            .panel
        reset()
        return mainPanel!!
    }

    override fun isModified(): Boolean {
        val s = VaptSettingsState.instance
        return serverUrlField.text.trim() != s.serverUrl ||
            String(apiKeyField.password).trim() != s.getApiKey() ||
            scanTypesField.text.trim() != s.scanTypes ||
            excludeSensitiveCheck.isSelected != s.excludeSensitiveFiles ||
            useLocalCliCheck.isSelected != s.useLocalCli ||
            localCliCommandField.text.trim() != s.localCliCommand
    }

    override fun apply() {
        val s = VaptSettingsState.instance
        s.serverUrl = serverUrlField.text.trim().trimEnd('/')
        s.setApiKey(String(apiKeyField.password).trim())
        s.scanTypes = scanTypesField.text.trim().ifEmpty { "deps,sast,secrets" }
        s.excludeSensitiveFiles = excludeSensitiveCheck.isSelected
        s.useLocalCli = useLocalCliCheck.isSelected
        s.localCliCommand = localCliCommandField.text.trim()
    }

    override fun reset() {
        val s = VaptSettingsState.instance
        serverUrlField.text = s.serverUrl
        apiKeyField.text = s.getApiKey()
        scanTypesField.text = s.scanTypes
        excludeSensitiveCheck.isSelected = s.excludeSensitiveFiles
        useLocalCliCheck.isSelected = s.useLocalCli
        localCliCommandField.text = s.localCliCommand
    }
}
