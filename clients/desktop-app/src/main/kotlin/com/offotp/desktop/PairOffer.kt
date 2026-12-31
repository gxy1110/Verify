package com.offotp.desktop

import com.offotp.client.state.GridLensRequest
import java.io.RandomAccessFile
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

internal fun receiveOffer(): GridLensRequest? = runCatching {
    val home = Path.of(System.getProperty("user.home"))
    val dir = home.resolve(".gridlens-pair")
    val marker = dir.resolve("offer")
    if (Files.isSymbolicLink(dir) || !Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS)
        || Files.size(marker) !in 40..42 || Files.getOwner(marker) != Files.getOwner(dir)
        || System.currentTimeMillis() - Files.getLastModifiedTime(marker).toMillis() !in -2000..90000) return null
    val token = Files.readString(marker).trim()
    if (!Regex("[a-f0-9]{40}").matches(token)) return null
    val out = ByteBuffer.allocate(513)
    if (System.getProperty("os.name").startsWith("Windows")) {
        RandomAccessFile("\\\\.\\pipe\\gridlens-$token", "rw").use { pipe ->
            pipe.writeBytes(token + "\n")
            while (out.hasRemaining()) {
                val b = pipe.read()
                if (b == -1 || b == 10) break
                out.put(b.toByte())
            }
        }
    } else {
        SocketChannel.open(StandardProtocolFamily.UNIX).use { socket ->
            socket.connect(UnixDomainSocketAddress.of(dir.resolve("p-" + token.take(16))))
            val input = ByteBuffer.wrap((token + "\n").toByteArray())
            while (input.hasRemaining()) socket.write(input)
            socket.configureBlocking(false)
            val end = System.nanoTime() + 2_000_000_000L
            while (out.hasRemaining() && System.nanoTime() < end) {
                val n = socket.read(out)
                if (n < 0 || (out.position() > 0 && out.get(out.position()-1).toInt() == 10)) break
                if (n == 0) Thread.sleep(10)
            }
        }
    }
    GridLensRequest.parse(String(out.array(), 0, out.position(), Charsets.UTF_8).trim())
}.getOrNull()
