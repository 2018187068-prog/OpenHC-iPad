package io.github.gcbond.openhc.bridge

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

internal actual fun hiSightDate():String=SimpleDateFormat("yyyy-MM-dd HH:mm:ss a EEE",Locale.US).format(Date())
