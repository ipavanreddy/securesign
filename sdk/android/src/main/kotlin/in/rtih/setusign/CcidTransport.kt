package `in`.rtih.setusign

import android.content.Context
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager

/**
 * USB CCID transport (Android USB Host API).
 *
 * The SetuSign dongle is a class-compliant CCID smart-card reader, so Android
 * needs no vendor driver: we enumerate USB devices, find the CCID interface
 * (class 0x0B), and exchange APDUs by wrapping them in CCID PC_to_RDR_XfrBlock
 * messages over the bulk endpoints. This is the transport the whole SDK sits on.
 *
 * (Reference implementation — the CCID framing is shown in [transmit].)
 */
class CcidTransport private constructor(
    private val connection: UsbDeviceConnection,
    private val bulkIn: UsbEndpoint,
    private val bulkOut: UsbEndpoint,
    private val ccidInterface: UsbInterface,
) {
    @Volatile var isConnected: Boolean = true
        private set

    private var sequence: Byte = 0

    companion object {
        private const val CCID_INTERFACE_CLASS = 0x0B
        private const val ACTION_USB_PERMISSION = "in.rtih.setusign.USB_PERMISSION"

        /** Find, request permission for, and open the first SetuSign token. */
        fun open(context: Context): CcidTransport? {
            val manager = context.getSystemService(Context.USB_SERVICE) as UsbManager
            val device = manager.deviceList.values.firstOrNull(::isSetuSignToken) ?: return null
            require(manager.hasPermission(device)) {
                "Request USB permission with ACTION_USB_PERMISSION before open()."
            }
            val iface = (0 until device.interfaceCount)
                .map(device::getInterface)
                .first { it.interfaceClass == CCID_INTERFACE_CLASS }
            val connection = manager.openDevice(device) ?: return null
            connection.claimInterface(iface, true)
            val (inEp, outEp) = bulkEndpoints(iface)
            return CcidTransport(connection, inEp, outEp, iface)
        }

        private fun isSetuSignToken(d: UsbDevice): Boolean =
            (0 until d.interfaceCount).any { d.getInterface(it).interfaceClass == CCID_INTERFACE_CLASS }

        private fun bulkEndpoints(iface: UsbInterface): Pair<UsbEndpoint, UsbEndpoint> {
            var inEp: UsbEndpoint? = null
            var outEp: UsbEndpoint? = null
            for (i in 0 until iface.endpointCount) {
                val ep = iface.getEndpoint(i)
                if (ep.type != UsbConstants.USB_ENDPOINT_XFER_BULK) continue
                if (ep.direction == UsbConstants.USB_DIR_IN) inEp = ep else outEp = ep
            }
            return requireNotNull(inEp) to requireNotNull(outEp)
        }
    }

    /**
     * Send one ISO-7816 APDU and return the card's response APDU.
     * Wraps the command in a CCID PC_to_RDR_XfrBlock (message type 0x6F) and
     * unwraps the RDR_to_PC_DataBlock (0x80) reply.
     */
    fun transmit(apdu: ByteArray): ByteArray {
        val header = byteArrayOf(
            0x6F,                                            // PC_to_RDR_XfrBlock
            (apdu.size and 0xFF).toByte(),
            ((apdu.size shr 8) and 0xFF).toByte(), 0, 0,     // dwLength (LE)
            0x00,                                            // bSlot
            sequence++,                                      // bSeq
            0x00, 0x00, 0x00,                                // params
        )
        val message = header + apdu
        connection.bulkTransfer(bulkOut, message, message.size, TIMEOUT_MS)

        val reply = ByteArray(BUFFER)
        val read = connection.bulkTransfer(bulkIn, reply, reply.size, TIMEOUT_MS)
        require(read >= CCID_HEADER) { "Short CCID reply ($read bytes)" }
        val len = (reply[1].toInt() and 0xFF) or ((reply[2].toInt() and 0xFF) shl 8)
        return reply.copyOfRange(CCID_HEADER, CCID_HEADER + len)
    }

    fun close() {
        isConnected = false
        connection.releaseInterface(ccidInterface)
        connection.close()
    }

    private companion object {
        const val TIMEOUT_MS = 5_000
        const val BUFFER = 4096
        const val CCID_HEADER = 10
    }
}
