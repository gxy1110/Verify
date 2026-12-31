package com.offotp.client.state

import com.offotp.core.KeyPayload

/** Only accept the application-specific form on the same-device channel. */
class GridLensRequest private constructor(val label: String, val fingerprint: String, val uri: String) {
    companion object {
        fun parse(text: String): GridLensRequest? = runCatching {
            if (text.length > 512 || !text.startsWith("kotp://v1?")) return null
            val key = KeyPayload.parseInputOrUri(text)
            try {
                val label = key.suggestedLabel ?: return null
                if (!Regex("GridLens · [A-F0-9]{8}").matches(label)) return null
                GridLensRequest(label, key.payload.fingerprint, text)
            } finally {
                key.payload.close()
            }
        }.getOrNull()
    }
}
