package com.ali.icyng
object WgQuickGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val pub = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        val conf = "[Interface]\nPrivateKey = $priv # mine\nAddress = 10.0.0.2/32\nAddress = fd00::2/128\nDNS = 1.1.1.1\nDNS = 8.8.8.8\n[Peer]\nPublicKey = $pub\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\nAllowedIPs = ::/0\n"
        val p = Profile.parseWireGuardConf(conf, "")
        check(p != null)
        check(p!!.param("address")!!.contains("fd00::2"))
        check(p.param("dns")!!.contains("8.8.8.8"))
        check(p.param("allowedIPs")!!.contains("::/0"))
    }
}
