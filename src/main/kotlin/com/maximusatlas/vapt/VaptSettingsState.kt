package com.maximusatlas.vapt

import com.intellij.credentialStore.CredentialAttributes
import com.intellij.credentialStore.Credentials
import com.intellij.credentialStore.generateServiceName
import com.intellij.ide.passwordSafe.PasswordSafe
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.PersistentStateComponent
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage

@State(
    name = "com.maximusatlas.vapt.VaptSettingsState",
    storages = [Storage("MaximusAtlasVaptSettings.xml")]
)
class VaptSettingsState : PersistentStateComponent<VaptSettingsState> {
    var serverUrl: String = "https://vapt.maximusatlas.com"
    var ciApiKey: String = ""
    var gitToken: String = ""
    var scanTypes: String = "deps,sast,secrets"
    var excludeSensitiveFiles: Boolean = false
    var useLocalCli: Boolean = false
    var localCliCommand: String = ""

    override fun getState(): VaptSettingsState = this

    override fun loadState(state: VaptSettingsState) {
        this.serverUrl = state.serverUrl
        this.scanTypes = state.scanTypes
        if (state.ciApiKey.isNotBlank()) {
            setApiKey(state.ciApiKey)
            this.ciApiKey = ""
        }
    }

    fun getApiKey(): String {
        val stored = PasswordSafe.instance.getPassword(credentialAttributes())
        if (!stored.isNullOrBlank()) return stored
        if (ciApiKey.isNotBlank()) {
            setApiKey(ciApiKey)
            val migrated = ciApiKey
            ciApiKey = ""
            return migrated
        }
        return ""
    }

    fun setApiKey(key: String) {
        val trimmed = key.trim()
        val attrs = credentialAttributes()
        if (trimmed.isEmpty()) {
            PasswordSafe.instance.set(attrs, null)
        } else {
            PasswordSafe.instance.set(attrs, Credentials("ci_api_key", trimmed))
        }
        ciApiKey = ""
    }

    private fun credentialAttributes(): CredentialAttributes =
        CredentialAttributes(generateServiceName("MaximusAtlasVapt", "ci_api_key"))

    companion object {
        val instance: VaptSettingsState
            get() = ApplicationManager.getApplication().getService(VaptSettingsState::class.java)
    }
}
