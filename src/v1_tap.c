/* v1_tap.c - Vista video source for the relay (runs on the rooted V1 goggles).
 *
 * Taps the goggles' own cleartext H.264 re-encode off the DMI media bus (the proven
 * dvtap path: /dev/dmi_media_control + /dev/dmi_media_video, CLAIM/mmap/RELEASE), and
 * emits a self-contained Annex-B elementary stream in the relay framing (frame_proto.h)
 * to a single output fd (default stdout, or a FIFO/path given as argv[1]).
 *
 * Why this source: the air unit's over-the-air stream is AES-CTR ciphertext inside the
 * sealed DSP carveout and is not reachable from the application processor (see
 * research/findings.md). The goggles' GND_STO ("store"/DVR) encoder output IS cleartext
 * H.264 and decodes with zero errors (captures/v1tap). That is what we relay.
 *
 * Self-contained output: the DMI "begin" packet carries SPS+PPS out of band and the
 * inline frames are slices only. This tap captures SPS/PPS once and PREPENDS them to
 * every IDR access unit, and guarantees every emitted AU is start-code delimited, so the
 * G3 decoder can lock from any IDR with no side channel.
 *
 * Read-only w.r.t. the filesystem; drives only the media command bus + reads DMA packets.
 * Does not touch /system or any flash partition.
 *
 * usage: v1_tap [out_path] [cmd_id]
 *   out_path   output file/FIFO for the framed stream (default: - = stdout)
 *   cmd_id     start command (default 102 = GND_STO_START; 0 = GND_LV_START)
 *
 * build (NDK): armv7a-linux-androideabi23-clang -O2 -o v1_tap v1_tap.c   (dynamic)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include "frame_proto.h"

#define MEDIA_CONTROL_PATH "/dev/dmi_media_control"
#define MEDIA_VIDEO_PATH   "/dev/dmi_media_video"

#define CLAIM_BRIDGE_IO_PKT   0x800c4207u
#define RELEASE_BRIDGE_IO_PKT 0x400c4208u

#define CMD_GND_LV_START   0
#define CMD_GND_LV_STOP    1
#define CMD_GND_STO_START  102
#define CMD_GND_STO_STOP   103

struct media_apcp_cmd { int8_t magic[4]; uint32_t cmd_id; uint32_t param1; uint32_t param2; };
struct bridge_io_pkt  { uint32_t paddr; uint32_t size; uint32_t notify; };

#define H_MSGTYPE   0x08   /* 1 = begin, 3 = end, else = frame */
#define H_DATAOFF   0x0c
#define H_FRAMELEN  0x10
#define H_FRAMECTR  0x18

static volatile sig_atomic_t g_stop = 0;
static void on_sigint(int s) { (void)s; g_stop = 1; }

/* captured SPS/PPS as ready-to-emit Annex-B NALs (start code + NAL) */
static uint8_t g_hdr[256];
static size_t  g_hdrlen = 0;
static int     g_have_hdr = 0;

static int w_all(int fd, const void *buf, size_t n) {
	const uint8_t *p = buf;
	while (n) {
		ssize_t w = write(fd, p, n);
		if (w < 0) { if (errno == EINTR) continue; return -1; }
		p += w; n -= (size_t)w;
	}
	return 0;
}

static int send_cmd(int ctl_fd, uint32_t cmd_id) {
	struct media_apcp_cmd c; struct timespec ts;
	memset(&c, 0, sizeof c);
	c.magic[0]='m'; c.magic[1]='d'; c.magic[2]='i'; c.magic[3]='a';
	c.cmd_id = cmd_id;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	c.param1 = (uint32_t)ts.tv_sec;
	ssize_t n = write(ctl_fd, &c, sizeof c);
	fprintf(stderr, "[v1_tap] sent cmd %u -> write()=%zd\n", cmd_id, n);
	return (n == (ssize_t)sizeof c) ? 0 : -1;
}

/* Build g_hdr = [00000001][SPS][00000001][PPS] from the begin packet payload by locating
 * the SPS (nal type 7) and PPS (nal type 8) NAL headers inside it. The begin payload may
 * be raw-concatenated NALs or length-prefixed; scanning for the type bytes is robust for
 * the known Vista config (SPS 0x67.., PPS 0x68..). */
static void capture_hdr(const uint8_t *p, size_t len) {
	if (g_have_hdr || len < 4 || len > 4096) return;
	long sps = -1, pps = -1;
	for (size_t i = 0; i + 1 < len; i++) {
		uint8_t nal = p[i];
		if ((nal & 0x80) != 0) continue;              /* forbidden_zero_bit must be 0 */
		if ((nal & 0x1f) == 7 && sps < 0) sps = (long)i;
		else if ((nal & 0x1f) == 8 && pps < 0 && sps >= 0) pps = (long)i;
	}
	if (sps < 0 || pps < 0 || pps <= sps) return;
	size_t sps_len = (size_t)(pps - sps);
	/* trim trailing zero padding that often follows PPS in the begin blob */
	size_t end = len; while (end > (size_t)pps + 1 && p[end-1] == 0) end--;
	size_t pps_len = end - (size_t)pps;
	if (sps_len + pps_len + 8 > sizeof g_hdr) return;
	size_t o = 0;
	memcpy(g_hdr+o, FP_STARTCODE, 4); o += 4;
	memcpy(g_hdr+o, p+sps, sps_len);  o += sps_len;
	memcpy(g_hdr+o, FP_STARTCODE, 4); o += 4;
	memcpy(g_hdr+o, p+pps, pps_len);  o += pps_len;
	g_hdrlen = o; g_have_hdr = 1;
	fprintf(stderr, "[v1_tap] captured SPS(%zuB)+PPS(%zuB) config, %zuB total\n",
	        sps_len, pps_len, g_hdrlen);
}

/* Return offset of the first NAL header byte in an AnnexB buffer (after its start code),
 * or -1 if the buffer does not begin with a start code. */
static long first_nal_after_startcode(const uint8_t *p, size_t n) {
	if (n >= 4 && p[0]==0 && p[1]==0 && p[2]==0 && p[3]==1) return 4;
	if (n >= 3 && p[0]==0 && p[1]==0 && p[2]==1) return 3;
	return -1;
}

/* Emit one framed access unit, normalising to Annex-B and prepending SPS/PPS on IDR. */
static int emit_au(int out, uint32_t seq, const uint8_t *au, size_t len) {
	uint8_t lead[4]; size_t leadn = 0;
	long sc = first_nal_after_startcode(au, len);
	uint8_t nal_type;
	if (sc < 0) {                       /* raw NAL(s): synthesise a leading start code */
		memcpy(lead, FP_STARTCODE, 4); leadn = 4;
		nal_type = (len ? au[0] : 0) & 0x1f;
	} else {
		nal_type = au[sc] & 0x1f;
	}
	int is_idr = (nal_type == 5);
	size_t total = leadn + (is_idr && g_have_hdr ? g_hdrlen : 0) + len;
	struct fp_hdr h = { (uint32_t)total, seq };
	if (w_all(out, &h, sizeof h) < 0) return -1;
	if (is_idr && g_have_hdr && w_all(out, g_hdr, g_hdrlen) < 0) return -1;
	if (leadn && w_all(out, lead, leadn) < 0) return -1;
	if (w_all(out, au, len) < 0) return -1;
	return 0;
}

int main(int argc, char **argv) {
	const char *out_path = (argc > 1) ? argv[1] : "-";
	uint32_t start_cmd = (argc > 2) ? (uint32_t)strtoul(argv[2], NULL, 0) : CMD_GND_STO_START;
	uint32_t stop_cmd  = (start_cmd == CMD_GND_LV_START) ? CMD_GND_LV_STOP : CMD_GND_STO_STOP;

	signal(SIGINT, on_sigint); signal(SIGTERM, on_sigint); signal(SIGPIPE, SIG_IGN);

	int out = (strcmp(out_path, "-") == 0) ? STDOUT_FILENO : open(out_path, O_WRONLY);
	if (out < 0) { perror("open out"); return 1; }

	int ctl_fd = open(MEDIA_CONTROL_PATH, O_RDWR);
	if (ctl_fd < 0) perror("open media_control (continuing passive)");
	const char *vid_path = getenv("V1TAP_DEV"); if (!vid_path || !*vid_path) vid_path = MEDIA_VIDEO_PATH;
	int vid_fd = open(vid_path, O_RDWR);
	if (vid_fd < 0) vid_fd = open(vid_path, O_RDONLY);
	if (vid_fd < 0) { perror("open video dev"); return 1; }
	fprintf(stderr, "[v1_tap] tap=%s out=%s start=%u\n", vid_path, out_path, start_cmd);

	long page = sysconf(_SC_PAGESIZE); if (page <= 0) page = 4096;
	if (ctl_fd >= 0) send_cmd(ctl_fd, start_cmd);

	uint32_t seq = 0, empty = 0; uint64_t bytes = 0; long frames = 0;
	while (!g_stop) {
		struct bridge_io_pkt pkt; memset(&pkt, 0, sizeof pkt);
		if (ioctl(vid_fd, CLAIM_BRIDGE_IO_PKT, &pkt) < 0) {
			if (g_stop) break;
			if (++empty > 2000) { fprintf(stderr, "[v1_tap] no packets\n"); break; }
			usleep(1500); continue;
		}
		if (pkt.size == 0) { ioctl(vid_fd, RELEASE_BRIDGE_IO_PKT, &pkt); usleep(1500); continue; }

		uint32_t aligned = pkt.paddr & ~(uint32_t)(page - 1);
		uint32_t slack = pkt.paddr - aligned;
		size_t map_len = (size_t)slack + pkt.size;
		uint8_t *m = mmap(NULL, map_len, PROT_READ|PROT_WRITE, MAP_SHARED, vid_fd, (off_t)aligned);
		if (m == MAP_FAILED) { perror("mmap"); ioctl(vid_fd, RELEASE_BRIDGE_IO_PKT, &pkt); usleep(1500); continue; }
		uint8_t *base = m + slack;

		uint32_t msgtype  = *(volatile uint32_t *)(base + H_MSGTYPE);
		uint32_t dataoff  = *(volatile uint32_t *)(base + H_DATAOFF);
		uint32_t framelen = *(volatile uint32_t *)(base + H_FRAMELEN);

		if (msgtype == 1) {
			if ((size_t)dataoff + framelen <= map_len && framelen)
				capture_hdr(base + dataoff, framelen);
		} else if (msgtype == 3) {
			/* end of stream marker; ignore */
		} else {
			if ((size_t)dataoff + framelen <= map_len && framelen > 0 && framelen <= FP_MAX_AU) {
				if (emit_au(out, seq++, base + dataoff, framelen) < 0) {
					munmap(m, map_len); ioctl(vid_fd, RELEASE_BRIDGE_IO_PKT, &pkt);
					fprintf(stderr, "[v1_tap] output closed, stopping\n"); break;
				}
				bytes += framelen; frames++;
				if (frames < 4 || (frames % 100) == 0)
					fprintf(stderr, "[v1_tap] au %ld seq=%u len=%u\n", frames, seq-1, framelen);
			}
		}
		munmap(m, map_len); ioctl(vid_fd, RELEASE_BRIDGE_IO_PKT, &pkt);
		empty = 0; usleep(1500);
	}

	if (ctl_fd >= 0) { send_cmd(ctl_fd, stop_cmd); close(ctl_fd); }
	if (out != STDOUT_FILENO) close(out);
	close(vid_fd);
	fprintf(stderr, "[v1_tap] done: %ld AUs, %llu bytes\n", frames, (unsigned long long)bytes);
	return 0;
}
