/* frame_proto.h - wire framing shared by the V1 tap, the USB transport, and the G3 sink.
 *
 * One H.264 access unit per record, little-endian:
 *
 *     [u32 size][u32 seq][ AnnexB access unit : size bytes ]
 *
 *   size == 0        -> latency ping (no payload); the sink echoes it back as a pong.
 *   seq              -> monotonic access-unit counter from the source.
 *   access unit      -> Annex-B (start-code delimited) NALs. Every IDR AU is self
 *                       contained: SPS + PPS NALs are prepended ahead of the IDR slice,
 *                       so a decoder can lock on from any IDR without side-band config.
 *
 * This is deliberately identical in shape to DJI's own "simulator receiver" input
 * framing (size/seq/AU), so the G3 OMX sink can be fed byte-for-byte from the tap.
 */
#ifndef FRAME_PROTO_H
#define FRAME_PROTO_H
#include <stdint.h>

#define FP_MAX_AU (4u * 1024 * 1024)   /* hard cap on a single access unit (sanity) */

struct fp_hdr {
	uint32_t size;   /* AU length in bytes, 0 == ping */
	uint32_t seq;    /* monotonic */
};

/* Annex-B 4-byte start code. */
static const uint8_t FP_STARTCODE[4] = { 0x00, 0x00, 0x00, 0x01 };

#endif /* FRAME_PROTO_H */
