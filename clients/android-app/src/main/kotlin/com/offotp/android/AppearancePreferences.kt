package com.offotp.android

import android.content.Context
import androidx.compose.runtime.Immutable
import dev.daji.designkit.core.theme.DkColorMode
import dev.daji.designkit.core.theme.DkThemeConfig
import dev.daji.designkit.core.theme.DkUiMode

enum class VerifyColorChoice(val key: String, val label: String, val dkMode: DkColorMode) {
    SYSTEM("SYSTEM", "跟随系统", DkColorMode.SYSTEM),
    LIGHT("LIGHT", "浅色", DkColorMode.LIGHT),
    DARK("DARK", "深色", DkColorMode.DARK);

    companion object {
        fun fromKey(raw: String?): VerifyColorChoice =
            entries.firstOrNull { it.key == raw } ?: SYSTEM
    }
}

@Immutable
data class AppearanceState(
    val uiMode: DkUiMode = DkUiMode.Miuix,
    val colorChoice: VerifyColorChoice = VerifyColorChoice.SYSTEM,
    val glassBottomBar: Boolean = true,
) {
    fun toThemeConfig(): DkThemeConfig = DkThemeConfig(
        colorMode = colorChoice.dkMode,
    )
}

internal object AppearancePreferences {
    private const val PREF_NAME = "appearance"
    private const val KEY_MIUIX = "miuix"
    private const val KEY_COLOR_MODE = "color_mode"
    private const val KEY_GLASS_BAR = "glass_bar"

    fun load(context: Context): AppearanceState {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val useMiuix = prefs.getBoolean(KEY_MIUIX, true)
        val colorChoice = VerifyColorChoice.fromKey(prefs.getString(KEY_COLOR_MODE, null))
        val glass = prefs.getBoolean(KEY_GLASS_BAR, true)
        return AppearanceState(
            uiMode = if (useMiuix) DkUiMode.Miuix else DkUiMode.Material,
            colorChoice = colorChoice,
            glassBottomBar = glass,
        )
    }

    fun save(context: Context, state: AppearanceState) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_MIUIX, state.uiMode == DkUiMode.Miuix)
            .putString(KEY_COLOR_MODE, state.colorChoice.key)
            .putBoolean(KEY_GLASS_BAR, state.glassBottomBar)
            .apply()
    }
}
