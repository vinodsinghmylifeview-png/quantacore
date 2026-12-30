package live.quantacore.miner

object NativeMiner {
    init {
        System.loadLibrary("quantacore_android_miner")
    }

    external fun mineBatch(
        headerHex: String,
        networkId: Int,
        shareBits: Long,
        memKib: Int,
        timeCost: Int,
        startNonce: Long,
        batchSize: Int
    ): String
}
