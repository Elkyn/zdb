package dev.zdb

object ZdbNative {
    init {
        System.loadLibrary("zdb_jni")
    }

    @JvmStatic
    external fun nativeAbiVersion(): Int

    @JvmStatic
    external fun nativeOpen(dataDir: String, configJsonOrNull: String?): Long

    @JvmStatic
    external fun nativeClose(handle: Long)

    @JvmStatic
    external fun nativeValidateAuth(handle: Long, identity: ByteArray): ByteArray

    @JvmStatic
    external fun nativeMutateAuth(handle: Long, request: ByteArray, identity: ByteArray?): ByteArray

    @JvmStatic
    external fun nativeQueryAuth(handle: Long, request: ByteArray, identity: ByteArray?): ByteArray

    @JvmStatic
    external fun nativeExplainAuth(handle: Long, request: ByteArray, identity: ByteArray?): ByteArray

    @JvmStatic
    external fun nativePullChangesChecked(
        handle: Long, partitionId: String, afterRev: Long, ordinal: Long,
        hasEpoch: Boolean, epoch: Long, identity: ByteArray?
    ): ByteArray

    @JvmStatic
    external fun nativeMutate(handle: Long, wireReq: ByteArray): ByteArray

    @JvmStatic
    external fun nativeQuery(handle: Long, wireReq: ByteArray): ByteArray

    @JvmStatic
    external fun nativeGet(handle: Long, path: String, authCtxOrNull: ByteArray?): ByteArray

    @JvmStatic
    external fun nativeRegisterIndex(handle: Long, defWireOrJson: ByteArray): Int

    @JvmStatic
    external fun nativeRegisterPolicy(handle: Long, pattern: String, rulesJson: String): Int

    @JvmStatic
    external fun nativePullChanges(handle: Long, partitionId: String, afterRev: Long): ByteArray

    @JvmStatic
    external fun nativePullChangesCursor(handle: Long, partitionId: String, afterRev: Long, afterOrdinal: Long): ByteArray

    @JvmStatic
    external fun nativeExplain(handle: Long, wireReq: ByteArray): ByteArray

    @JvmStatic
    external fun nativeStatsJson(handle: Long): String

    @JvmStatic
    external fun nativeValueCompare(aEnc: ByteArray, bEnc: ByteArray): Int

    @JvmStatic
    external fun nativeBucketFnv1a(idBytes: ByteArray, n: Int): Int
}
