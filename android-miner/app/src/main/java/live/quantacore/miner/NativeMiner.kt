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

    external fun createWallet(algoId: Int): String
    external fun restoreWallet(algoId: Int, phrase: String): String
    external fun encryptWalletJson(walletJson: String, password: String): String
    external fun decryptWalletJson(encryptedJson: String, password: String): String
    external fun signTransaction(
        walletJson: String,
        utxosJson: String,
        toAddr: String,
        amountQcr: String,
        feeQcr: String
    ): String
}
