package com.osint.scanner.data.network

/**
 * Minimal IPv4 CIDR helpers — enough for the on-device network scan,
 * without pulling in a whole networking library.
 */
internal data class Cidr(val address: Long, val prefix: Int) {
    val mask: Long = if (prefix == 0) 0L else ((-1L).ushr(32 - prefix) shl (32 - prefix)) and 0xFFFFFFFFL
    val network: Long = address and mask
    val broadcast: Long = network or (mask.inv() and 0xFFFFFFFFL)

    fun cidrString(): String = "${network.toDotted()}/$prefix"

    /** Scannable hosts (skipping network + broadcast for /0–/30, inclusive for /31 & /32). */
    fun hosts(): Sequence<String> = sequence {
        when (prefix) {
            32 -> yield(address.toDotted())
            31 -> { yield(network.toDotted()); yield((network + 1).toDotted()) }
            else -> {
                var ip = network + 1
                while (ip < broadcast) {
                    yield(ip.toDotted())
                    ip += 1
                }
            }
        }
    }

    /** RFC1918 + loopback + link-local — same categories the backend accepts. */
    fun isPrivate(): Boolean {
        val n = network; val b = broadcast
        val rfc1918 = ((n and 0xFF000000L) == 0x0A000000L  && (b and 0xFF000000L) == 0x0A000000L)  || // 10/8
                      ((n and 0xFFF00000L) == 0xAC100000L  && (b and 0xFFF00000L) == 0xAC100000L)  || // 172.16/12
                      ((n and 0xFFFF0000L) == 0xC0A80000L  && (b and 0xFFFF0000L) == 0xC0A80000L)     // 192.168/16
        val loopback  = (n and 0xFF000000L) == 0x7F000000L && (b and 0xFF000000L) == 0x7F000000L
        val linkLocal = (n and 0xFFFF0000L) == 0xA9FE0000L && (b and 0xFFFF0000L) == 0xA9FE0000L
        return rfc1918 || loopback || linkLocal
    }
}

internal fun parseCidr(input: String): Cidr? {
    val s = input.trim()
    if (s.isEmpty()) return null
    val slash = s.indexOf('/')
    val addrStr = if (slash < 0) s else s.substring(0, slash)
    val prefix = if (slash < 0) 32 else s.substring(slash + 1).toIntOrNull() ?: return null
    if (prefix !in 0..32) return null
    val addr = addrStr.parseDotted() ?: return null
    return Cidr(addr, prefix)
}

private fun String.parseDotted(): Long? {
    val parts = split('.')
    if (parts.size != 4) return null
    var v = 0L
    for (p in parts) {
        val n = p.toIntOrNull() ?: return null
        if (n !in 0..255) return null
        v = (v shl 8) or n.toLong()
    }
    return v
}

private fun Long.toDotted(): String =
    "${(this ushr 24) and 0xFF}.${(this ushr 16) and 0xFF}.${(this ushr 8) and 0xFF}.${this and 0xFF}"
