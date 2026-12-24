package com.maximusatlas.vapt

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

    override fun getState(): VaptSettingsState = this

    override fun loadState(state: VaptSettingsState) {
        this.serverUrl = state.serverUrl
        this.ciApiKey = state.ciApiKey
        this.scanTypes = state.scanTypes
    }

    companion object {
        val instance: VaptSettingsState
            get() = ApplicationManager.getApplication().getService(VaptSettingsState::class.java)
    }
}
