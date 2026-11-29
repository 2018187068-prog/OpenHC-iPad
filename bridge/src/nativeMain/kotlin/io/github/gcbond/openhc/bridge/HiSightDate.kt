package io.github.gcbond.openhc.bridge

import platform.Foundation.NSDate
import platform.Foundation.NSDateFormatter
import platform.Foundation.NSLocale

internal actual fun hiSightDate():String=NSDateFormatter().run {
    locale=NSLocale(localeIdentifier="en_US_POSIX")
    dateFormat="yyyy-MM-dd HH:mm:ss a EEE"
    stringFromDate(NSDate())
}
