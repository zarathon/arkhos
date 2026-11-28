package io.arkhos.sdk

import java.io.InputStream
import java.time.Duration

/**
 * Idiomatic Kotlin DSL & Extension wrappers over [ArkhosClient].
 *
 * Allows Kotlin applications and coroutines to initialize and consume Arkhos File Vault
 * with clean named arguments, lambda builders, and automatic [InputStream] resource management.
 */
object ArkhosKotlinDsl {

    /**
     * Constructs an [ArkhosClient] using a Kotlin builder lambda.
     */
    inline fun arkhosClient(baseUrl: String, block: ArkhosClient.Builder.() -> Unit): ArkhosClient {
        val builder = ArkhosClient.builder(baseUrl)
        builder.block()
        return builder.build()
    }
}

/**
 * Streams an [InputStream] to Arkhos in O(1) RAM using Kotlin named parameters.
 */
fun ArkhosClient.upload(
    logicalPath: String,
    bodyStream: InputStream,
    customMetadata: Map<String, String> = emptyMap(),
    retainDays: Int = 0
): ArkhosClient.FileMetadata {
    val opts = ArkhosClient.UploadOptions(logicalPath, customMetadata, retainDays)
    return this.uploadStream(opts, bodyStream)
}

/**
 * Downloads a decrypted stream and passes it to [block], closing the stream automatically.
 */
inline fun <T> ArkhosClient.useDownloadStream(
    fileId: String,
    block: (ArkhosClient.DownloadStreamResult) -> T
): T {
    return this.downloadStream(fileId).use(block)
}

/**
 * Downloads a partial decrypted byte range (`HTTP 206 Partial Content`) and closes the stream automatically.
 */
inline fun <T> ArkhosClient.useDownloadRange(
    fileId: String,
    start: Long,
    end: Long,
    block: (ArkhosClient.DownloadStreamResult) -> T
): T {
    return this.downloadRangeStream(fileId, start, end).use(block)
}
