// SPDX-License-Identifier: GPL-2.0-only
/*
 * psyche_diag - minimal /dev/diag compatibility shim for SDX55M over MHI.
 *
 * This is route B: it exposes the CAF-style /dev/diag character device
 * expected by libdiag.so / libdiag_system.so, binds the MHI "DIAG"
 * channel and bridges userspace reads/writes to it.  The ioctl commands
 * are a pragmatic subset of the Qualcomm diagchar ABI; unknown commands
 * are logged and rejected with -ENOTTY.
 *
 * RX packets preserve boundaries: each MHI downlink transfer and each
 * kernel-injected control packet is one read() result, matching the
 * libdiag read-thread parser that expects exactly one message per read.
 */
#include <linux/atomic.h>
#include <linux/fs.h>
#include <linux/ioctl.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mod_devicetable.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <linux/mhi.h>

#define PSY_DRV_NAME		"psyche_diag"

int psyche_diag_core_init(void);
void psyche_diag_core_exit(void);
#define PSY_DIAG_MTU		0x8000
#define PSY_RX_MAX_PACKETS	8192

/* Remote DCI framing constants (CAF diagchar ABI). */
#define PSY_DCI_MAX_PKT		8710
#define PSY_DCI_HDR_LEN		5
#define PSY_DCI_EXT_HDR_LEN	8
#define PSY_DCI_EXHDR_RSP_CODE	0x93
#define PSY_DCI_DELAY_RSP_CODE	0x94
#define PSY_DCI_CTRL_CODE	0x9a
#define PSY_DCI_EXT_CODE	0x98
#define PSY_DCI_LOG_CODE	0x10
#define PSY_DCI_EVT_CODE	0x60
#define PSY_DCI_HANDSHAKE_MAGIC	0xAABB1122u
#define PSY_DCI_MSG_HANDSHAKE	29u
#define PSY_DCI_MSG_CONN_STATUS	20u

static inline u16 psy_le16(const u8 *p)
{
	return p[0] | ((u16)p[1] << 8);
}

static inline u32 psy_le32(const u8 *p)
{
	return p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) |
	       ((u32)p[3] << 24);
}

/* Qualcomm diagchar ioctl command numbers used by libdiag userspace. */
enum psy_diag_ioctl {
	PSY_DIAG_IOCTL_REGISTER_CMD		= 0,
	PSY_DIAG_IOCTL_DEREGISTER_CMD		= 1,
	PSY_DIAG_IOCTL_SWITCH_LOGGING_NEW	= 7,
	PSY_DIAG_IOCTL_GET_SSID			= 8,
	PSY_DIAG_IOCTL_DEINIT			= 9,
	PSY_DIAG_IOCTL_DCI_RELEASE		= 21,
	PSY_DIAG_IOCTL_DCI_SUPPORT		= 22,
	PSY_DIAG_IOCTL_DCI_REGISTER		= 23,
	PSY_DIAG_IOCTL_DCI_HEALTH_STATS		= 25,
	PSY_DIAG_IOCTL_GET_LOG_STATUS		= 26,
	PSY_DIAG_IOCTL_GET_EVENT_STATUS		= 27,
	PSY_DIAG_IOCTL_DISABLE_LOGS		= 28,
	PSY_DIAG_IOCTL_DISABLE_EVENTS		= 29,
	PSY_DIAG_IOCTL_GET_REMOTE_MASK		= 32,
	PSY_DIAG_IOCTL_REAL_TIME		= 33,
	PSY_DIAG_IOCTL_GET_REAL_TIME_STATUS	= 34,
	PSY_DIAG_IOCTL_BUF_TX_MODE		= 35,
	PSY_DIAG_IOCTL_BUF_DRAIN		= 36,
	PSY_DIAG_IOCTL_REGISTER_CALLBACK	= 37,
	PSY_DIAG_IOCTL_HDLC_TOGGLE		= 38,
	PSY_DIAG_IOCTL_SWITCH_LOGGING_LEGACY	= 40,
	PSY_DIAG_IOCTL_HW_ACCEL_OP1		= 42,
	PSY_DIAG_IOCTL_HW_ACCEL_OP2		= 43,
	PSY_DIAG_IOCTL_HDLC_TOGGLE_MDM		= 44,
	PSY_DIAG_IOCTL_SYNC_MASKS		= 45,
	PSY_DIAG_IOCTL_GET_DEBUG_ALL_MASK	= 75,
	PSY_DIAG_IOCTL_QUERY_DEBUG_ALL_MASK	= 76,
};

struct psy_rx_packet {
	struct list_head node;
	size_t len;
	u8 data[] __aligned(8);
};

#define PSY_DCI_MAX_REQS	64

struct psy_dci_req {
	u32 tag;
	u32 uid;
	u32 client;
	bool used;
};

struct psyche_diag_state {
	struct mhi_device *mhi_diag;
	struct mhi_device *mhi_dci;
	bool prepared;
	bool dci_prepared;
	struct work_struct rx_refill;
	struct work_struct dci_refill;
	spinlock_t rx_lock;
	struct list_head rx_list;
	size_t rx_count;
	wait_queue_head_t rx_wq;
	atomic_t rx_dropped;
	atomic_t dci_dl_cnt;
	spinlock_t dci_lock;
	spinlock_t dci_rx_lock;
	u8 *dci_partial;
	u32 dci_partial_len;
	u32 dci_partial_total;
	u8 dci_logmask[16][512];
	u8 dci_evtmask[512];
	bool dci_logmask_used[16];
	bool dci_evtmask_used;
	bool dci_handshake_sent;
	struct work_struct dci_mask_work;
	u32 logging_mode;
	u32 peripheral_mask;
	atomic64_t st_xfer;
	atomic64_t st_bytes;
	atomic64_t st_pkts;
	atomic64_t st_logs;
	atomic64_t st_events;
	atomic64_t st_logdrop;
	atomic64_t st_evtdrop;
	atomic64_t st_ctrl;
	atomic64_t st_ext;
	atomic64_t st_rsp;
	atomic64_t st_rsp_ok;
	atomic64_t st_rsp_drop;
	atomic64_t st_bad;
	atomic64_t st_partial;
	struct psy_dci_req dci_reqs[PSY_DCI_MAX_REQS];
	u32 dci_next_tag;
};

static struct psyche_diag_state psy;
static LIST_HEAD(psy_rx_list);

static int psy_diag_filter = 1;
module_param(psy_diag_filter, int, 0644);
MODULE_PARM_DESC(psy_diag_filter, "Filter DCI records against client masks (0/1)");

static int psy_diag_fwd_req;
module_param(psy_diag_fwd_req, int, 0644);
MODULE_PARM_DESC(psy_diag_fwd_req, "Forward DCI packet requests (0x40 kind>0) to modem (0/1); off by default");

static void psy_diag_refill_dev(struct mhi_device *mdev)
{
	int free;
	int ret;

	if (!READ_ONCE(mdev) || !READ_ONCE(psy.prepared))
		return;

	free = mhi_get_free_desc_count(mdev, DMA_FROM_DEVICE);
	if (free < 0)
		return;
	if (free > 32)
		free = 32;

	while (free-- > 0) {
		struct sk_buff *skb;

		skb = alloc_skb(PSY_DIAG_MTU, GFP_KERNEL);
		if (!skb)
			break;
		ret = mhi_queue_skb(mdev, DMA_FROM_DEVICE, skb,
				    PSY_DIAG_MTU, MHI_EOT);
		if (ret) {
			kfree_skb(skb);
			break;
		}
	}
}

static void psy_diag_rx_refill(struct work_struct *work)
{
	if (READ_ONCE(psy.mhi_diag) && READ_ONCE(psy.prepared))
		psy_diag_refill_dev(READ_ONCE(psy.mhi_diag));
	if (READ_ONCE(psy.mhi_dci) && READ_ONCE(psy.dci_prepared))
		psy_diag_refill_dev(READ_ONCE(psy.mhi_dci));
}

static void psy_diag_enqueue_rx(const void *data, size_t len)
{
	struct psy_rx_packet *pkt;
	unsigned long flags;

	if (!len)
		return;
	if (len > PSY_DIAG_MTU)
		len = PSY_DIAG_MTU;

	pkt = kmalloc(sizeof(*pkt) + len, GFP_ATOMIC);
	if (!pkt) {
		atomic_inc(&psy.rx_dropped);
		return;
	}
	pkt->len = len;
	memcpy(pkt->data, data, len);

	spin_lock_irqsave(&psy.rx_lock, flags);
	if (READ_ONCE(psy.rx_count) >= PSY_RX_MAX_PACKETS) {
		spin_unlock_irqrestore(&psy.rx_lock, flags);
		kfree(pkt);
		atomic_inc(&psy.rx_dropped);
		return;
	}
	list_add_tail(&pkt->node, &psy_rx_list);
	WRITE_ONCE(psy.rx_count, psy.rx_count + 1);
	spin_unlock_irqrestore(&psy.rx_lock, flags);
	wake_up_interruptible(&psy.rx_wq);
}

static bool psy_diag_is_dci(struct mhi_device *mhi_dev);

static void psy_diag_ul_cb(struct mhi_device *mhi_dev,
			   struct mhi_result *result)
{
	struct sk_buff *skb = result->buf_addr;

	if (skb)
		consume_skb(skb);
}

static void psy_diag_enqueue_typed(const void *data, size_t len, u32 type)
{
	struct psy_rx_packet *pkt;
	unsigned long flags;

	pkt = kmalloc(sizeof(*pkt) + sizeof(u32) + len, GFP_ATOMIC);
	if (!pkt) {
		atomic_inc(&psy.rx_dropped);
		return;
	}
	memcpy(pkt->data, &type, sizeof(type));
	memcpy(pkt->data + sizeof(type), data, len);
	pkt->len = len + sizeof(type);
	spin_lock_irqsave(&psy.rx_lock, flags);
	if (READ_ONCE(psy.rx_count) < PSY_RX_MAX_PACKETS) {
		list_add_tail(&pkt->node, &psy_rx_list);
		WRITE_ONCE(psy.rx_count, psy.rx_count + 1);
		spin_unlock_irqrestore(&psy.rx_lock, flags);
		wake_up_interruptible(&psy.rx_wq);
	} else {
		spin_unlock_irqrestore(&psy.rx_lock, flags);
		kfree(pkt);
		atomic_inc(&psy.rx_dropped);
	}
}


static int psy_diag_send_dci_frame(const u8 *data, size_t len)
{
	struct mhi_device *dci = READ_ONCE(psy.mhi_dci);
	struct sk_buff *skb;
	int ret;

	if (!dci || !READ_ONCE(psy.dci_prepared))
		return -ENODEV;

	skb = alloc_skb(len, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	memcpy(skb_put(skb, len), data, len);
	ret = mhi_queue_skb(dci, DMA_TO_DEVICE, skb, len, MHI_EOT);
	if (ret)
		kfree_skb(skb);
	return ret;
}

static const u8 psy_dci_handshake[22] = {
	0x7e, 0x01, 0x11, 0x00, 0x9a,
	0x1d, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x22, 0x11, 0xbb, 0xaa,
	0x7e,
};

static int psy_diag_send_dci_logmask_nib(u8 nib)
{
	u8 hdr[24] = {
		0x7e, 0x01, 0x14, 0x02, 0x9a,
		0x09, 0x00, 0x00, 0x00,
		0x0b, 0x02, 0x00, 0x00,
		0x02, 0x03,
		0x01,
		0xf9, 0x0f, 0x00, 0x00,
		0x00, 0x02, 0x00, 0x00,
	};
	u8 *fr;
	unsigned long flags;
	int ret;

	hdr[15] = nib;
	fr = kmalloc(537, GFP_KERNEL);
	if (!fr)
		return -ENOMEM;
	memcpy(fr, hdr, sizeof(hdr));
	spin_lock_irqsave(&psy.dci_lock, flags);
	memcpy(fr + sizeof(hdr), psy.dci_logmask[nib & 0xf], 512);
	spin_unlock_irqrestore(&psy.dci_lock, flags);
	fr[536] = 0x7e;
	ret = psy_diag_send_dci_frame(fr, 537);
	kfree(fr);
	return ret;
}

static int psy_diag_send_dci_evtmask(void)
{
	u8 hdr[20] = {
		0x7e, 0x01, 0x10, 0x02, 0x9a,
		0x0a, 0x00, 0x00, 0x00,
		0x07, 0x02, 0x00, 0x00,
		0x02, 0x03,
		0x01,
		0x00, 0x02, 0x00, 0x00,
	};
	u8 *fr;
	unsigned long flags;
	int ret;
	int i;
	bool any = false;

	spin_lock_irqsave(&psy.dci_lock, flags);
	for (i = 0; i < 512; i++) {
		if (psy.dci_evtmask[i]) {
			any = true;
			break;
		}
	}
	hdr[15] = any ? 1 : 0;
	spin_unlock_irqrestore(&psy.dci_lock, flags);

	fr = kmalloc(533, GFP_KERNEL);
	if (!fr)
		return -ENOMEM;
	memcpy(fr, hdr, sizeof(hdr));
	spin_lock_irqsave(&psy.dci_lock, flags);
	memcpy(fr + sizeof(hdr), psy.dci_evtmask, 512);
	spin_unlock_irqrestore(&psy.dci_lock, flags);
	fr[532] = 0x7e;
	ret = psy_diag_send_dci_frame(fr, 533);
	kfree(fr);
	return ret;
}

static void psy_diag_dci_send_handshake_once(void)
{
	if (READ_ONCE(psy.dci_handshake_sent))
		return;
	psy_diag_send_dci_frame(psy_dci_handshake, sizeof(psy_dci_handshake));
	WRITE_ONCE(psy.dci_handshake_sent, true);
}

/*
 * Push a libdiag type-0x40 envelope:
 *   [u32 0x40][u32 client=1][u32 count=1][u32 kind][record...]
 * client=1 is the libdiag DCI slot of the modem (proc=1).
 */
static void psy_diag_dci_emit(u32 kind, const u8 *rec, u32 rlen)
{
	struct psy_rx_packet *pkt;
	unsigned long flags;
	u32 *h;

	if (!rlen || rlen + 16 > PSY_DIAG_MTU)
		return;
	pkt = kmalloc(sizeof(*pkt) + 16 + rlen, GFP_ATOMIC);
	if (!pkt) {
		atomic_inc(&psy.rx_dropped);
		return;
	}
	h = (u32 *)pkt->data;
	h[0] = 0x40;
	h[1] = 1;
	h[2] = 1;
	h[3] = kind;
	memcpy(pkt->data + 16, rec, rlen);
	pkt->len = 16 + rlen;

	spin_lock_irqsave(&psy.rx_lock, flags);
	if (READ_ONCE(psy.rx_count) >= PSY_RX_MAX_PACKETS) {
		spin_unlock_irqrestore(&psy.rx_lock, flags);
		kfree(pkt);
		atomic_inc(&psy.rx_dropped);
		return;
	}
	list_add_tail(&pkt->node, &psy_rx_list);
	WRITE_ONCE(psy.rx_count, psy.rx_count + 1);
	spin_unlock_irqrestore(&psy.rx_lock, flags);
	wake_up_interruptible(&psy.rx_wq);
}

static bool psy_diag_log_masked(u16 code)
{
	unsigned long flags;
	u32 nib = (code >> 12) & 0xf;
	u32 bit = code & 0xfff;
	bool ok;

	spin_lock_irqsave(&psy.dci_lock, flags);
	ok = !!(psy.dci_logmask[nib][bit >> 3] & (1u << (bit & 7)));
	spin_unlock_irqrestore(&psy.dci_lock, flags);
	return ok;
}

static bool psy_diag_evt_masked(u16 id)
{
	unsigned long flags;
	u32 bit = id & 0xfff;
	bool ok;

	spin_lock_irqsave(&psy.dci_lock, flags);
	ok = !!(psy.dci_evtmask[bit >> 3] & (1u << (bit & 7)));
	spin_unlock_irqrestore(&psy.dci_lock, flags);
	return ok;
}

/* extract_dci_log: body = [10 00][log_len u16][log_len u16][log_code u16][...] */
static void psy_diag_dci_log(const u8 *body, u32 blen)
{
	u16 log_length, log_code;

	if (blen < 8) {
		atomic64_inc(&psy.st_bad);
		return;
	}
	log_length = psy_le16(body + 2);
	log_code = psy_le16(body + 6);
	if (log_length < 4 || (u32)log_length + 4 > blen) {
		atomic64_inc(&psy.st_bad);
		return;
	}
	if (psy_diag_filter && !psy_diag_log_masked(log_code)) {
		atomic64_inc(&psy.st_logdrop);
		return;
	}
	atomic64_inc(&psy.st_logs);
	/* record starts at the inner length field (body + 4) */
	psy_diag_dci_emit(0xffffffffu, body + 4, log_length);
}

/* extract_dci_events: body = [60][series_len u16][event series...] */
static void psy_diag_dci_events(const u8 *body, u32 blen)
{
	u16 series_len;
	u32 off = 3;
	u8 ts[8] = {};

	if (blen < 3) {
		atomic64_inc(&psy.st_bad);
		return;
	}
	series_len = psy_le16(body + 1);
	if (!series_len || blen != (u32)series_len + 3) {
		atomic64_inc(&psy.st_bad);
		return;
	}
	while (off < series_len) {
		u16 pkt, eid, idp, ev_len;
		u8 ts_len, plf, plen;
		u32 payload_src, ev_total;
		u8 ev[512];

		if (off + 2 > blen) {
			atomic64_inc(&psy.st_bad);
			return;
		}
		pkt = psy_le16(body + off);
		eid = pkt & 0x0fff;
		if (pkt & 0x8000) {
			ts_len = 2;
		} else {
			ts_len = 8;
			if (off + 2 + ts_len > blen) {
				atomic64_inc(&psy.st_bad);
				return;
			}
			memcpy(ts, body + off + 2, 8);
		}
		if (((pkt & 0x6000) >> 13) == 3) {
			plf = 1;
			if (off + 2 + ts_len + 1 > blen) {
				atomic64_inc(&psy.st_bad);
				return;
			}
			plen = body[off + 2 + ts_len];
			if (plen >= 512 - 13 ||
			    off + ts_len + plen + 3 > blen) {
				atomic64_inc(&psy.st_bad);
				return;
			}
			payload_src = off + 2 + ts_len;
		} else {
			plf = 0;
			plen = (pkt & 0x6000) >> 13;
			if (plen >= 512 - 12 ||
			    off + ts_len + plen + 2 > blen) {
				atomic64_inc(&psy.st_bad);
				return;
			}
			payload_src = off + 2 + ts_len;
		}

		ev_len = 10 + plf + plen;
		ev[0] = ev_len & 0xff;
		ev[1] = ev_len >> 8;
		idp = pkt & 0x7fff;
		ev[2] = idp & 0xff;
		ev[3] = idp >> 8;
		memcpy(ev + 4, ts, 8);
		if (plf) {
			ev[12] = plen;
			memcpy(ev + 13, body + payload_src + 1, plen);
		} else {
			memcpy(ev + 12, body + payload_src, plen);
		}
		ev_total = 2 + ev_len;
		off += 2 + ts_len + plf + plen;
		if (off > blen) {
			atomic64_inc(&psy.st_bad);
			return;
		}
		if (psy_diag_filter && !psy_diag_evt_masked(eid)) {
			atomic64_inc(&psy.st_evtdrop);
			continue;
		}
		atomic64_inc(&psy.st_events);
		psy_diag_dci_emit(0xfffffffeu, ev, ev_total);
	}
}

/* extract_dci_ext_pkt: 8-byte extension header followed by a nested packet */
static void psy_diag_dci_ext(const u8 *body, u32 blen)
{
	const u8 *nested;
	u32 nlen;

	atomic64_inc(&psy.st_ext);
	if (blen < PSY_DCI_EXT_HDR_LEN + 1) {
		atomic64_inc(&psy.st_bad);
		return;
	}
	nested = body + PSY_DCI_EXT_HDR_LEN;
	nlen = blen - PSY_DCI_EXT_HDR_LEN;
	switch (nested[0]) {
	case PSY_DCI_LOG_CODE:
		/* record payload is identical; strip the ext header for now */
		psy_diag_dci_log(nested, nlen);
		break;
	case PSY_DCI_EVT_CODE:
		psy_diag_dci_events(nested, nlen);
		break;
	default:
		atomic64_inc(&psy.st_bad);
		break;
	}
}

/* extract_dci_ctrl_pkt: body = [9a][ctrl_pkt_id u32][...] */
static void psy_diag_dci_ctrl(const u8 *body, u32 blen)
{
	u32 id;

	atomic64_inc(&psy.st_ctrl);
	if (blen < 5)
		return;
	id = psy_le32(body + 1);
	if (id == PSY_DCI_MSG_HANDSHAKE) {
		if (blen >= 1 + 16 &&
		    psy_le32(body + 1 + 12) == PSY_DCI_HANDSHAKE_MAGIC) {
			/* modem acknowledged handshake: resend masks */
			schedule_work(&psy.dci_mask_work);
		}
	} else if (id == PSY_DCI_MSG_CONN_STATUS) {
		/* DCI connection status; nothing to forward */
	}
}

static u32 psy_diag_dci_req_add(u32 uid, u32 client)
{
	unsigned long flags;
	u32 tag = 0;
	int i;

	spin_lock_irqsave(&psy.dci_lock, flags);
	for (i = 0; i < PSY_DCI_MAX_REQS; i++) {
		if (!psy.dci_reqs[i].used) {
			u32 t = psy.dci_next_tag + 1;

			if (t == 0 || t > 0x7fffffffu)
				t = 1;
			psy.dci_next_tag = t;
			psy.dci_reqs[i].tag = t;
			psy.dci_reqs[i].uid = uid;
			psy.dci_reqs[i].client = client;
			psy.dci_reqs[i].used = true;
			tag = t;
			break;
		}
	}
	spin_unlock_irqrestore(&psy.dci_lock, flags);
	return tag;
}

static void psy_diag_dci_req_del(u32 tag)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&psy.dci_lock, flags);
	for (i = 0; i < PSY_DCI_MAX_REQS; i++) {
		if (psy.dci_reqs[i].used && psy.dci_reqs[i].tag == tag) {
			psy.dci_reqs[i].used = false;
			break;
		}
	}
	spin_unlock_irqrestore(&psy.dci_lock, flags);
}

/*
 * Remote DCI packet response (stock extract_dci_pkt_rsp):
 *   0x93: [93][tag u32][rsp...]
 *   0x94: [94][pad 3][tag u32][rsp...]
 * The userspace record is the packed diag_dci_pkt_rsp_header_t:
 *   [u32 type=0][u32 length=rsp_len+4][u8 delete_flag][u32 uid][rsp...]
 * where uid is the value from the request's dci_pkt_req_t.
 */
static void psy_diag_dci_rsp(const u8 *body, u32 blen)
{
	u32 cmd_len, tag, rsp_len, uid = 0, client = 0;
	const u8 *rsp;
	u8 del_flag = 0;
	bool found = false;
	unsigned long flags;
	u8 *rec;
	int i;

	atomic64_inc(&psy.st_rsp);
	cmd_len = (body[0] == PSY_DCI_EXHDR_RSP_CODE) ? 1 : 4;
	if (blen <= cmd_len + 4)
		return;
	tag = psy_le32(body + cmd_len);
	rsp = body + cmd_len + 4;
	rsp_len = blen - cmd_len - 4;

	spin_lock_irqsave(&psy.dci_lock, flags);
	for (i = 0; i < PSY_DCI_MAX_REQS; i++) {
		struct psy_dci_req *e = &psy.dci_reqs[i];

		if (!e->used || e->tag != tag)
			continue;
		uid = e->uid;
		client = e->client;
		if (rsp[0] != 0x80) {
			/* immediate response: one shot */
			del_flag = 1;
		} else if (rsp_len < 12) {
			/* malformed delayed response: drop, keep entry */
			break;
		} else {
			u16 delayed_id = psy_le16(rsp + 8);
			u16 rsp_count = psy_le16(rsp + 10);

			if (!delayed_id ||
			    (rsp_count > 0 && rsp_count < 0x1000))
				del_flag = 1;
			else
				del_flag = 0;
		}
		if (del_flag)
			e->used = false;
		found = true;
		break;
	}
	spin_unlock_irqrestore(&psy.dci_lock, flags);

	if (!found) {
		atomic64_inc(&psy.st_rsp_drop);
		return;
	}
	if (rsp_len + 9 + 16 > PSY_DIAG_MTU)
		return;
	rec = kmalloc(9 + rsp_len, GFP_ATOMIC);
	if (!rec) {
		atomic64_inc(&psy.st_rsp_drop);
		return;
	}
	rec[0] = (rsp_len + 4) & 0xff;
	rec[1] = ((rsp_len + 4) >> 8) & 0xff;
	rec[2] = ((rsp_len + 4) >> 16) & 0xff;
	rec[3] = ((rsp_len + 4) >> 24) & 0xff;
	rec[4] = del_flag;
	rec[5] = uid & 0xff;
	rec[6] = (uid >> 8) & 0xff;
	rec[7] = (uid >> 16) & 0xff;
	rec[8] = (uid >> 24) & 0xff;
	memcpy(rec + 9, rsp, rsp_len);
	atomic64_inc(&psy.st_rsp_ok);
	psy_diag_dci_emit(0, rec, 9 + rsp_len);
	kfree(rec);
	(void)client;
}

static void psy_diag_dci_dispatch(const u8 *frame, u32 total)
{
	const u8 *body = frame + 4;
	u32 blen = psy_le16(frame + 2);

	if (blen < 1 || total != (u32)blen + PSY_DCI_HDR_LEN) {
		atomic64_inc(&psy.st_bad);
		return;
	}
	atomic64_inc(&psy.st_pkts);
	switch (body[0]) {
	case PSY_DCI_LOG_CODE:
		psy_diag_dci_log(body, blen);
		break;
	case PSY_DCI_EVT_CODE:
		psy_diag_dci_events(body, blen);
		break;
	case PSY_DCI_EXT_CODE:
		psy_diag_dci_ext(body, blen);
		break;
	case PSY_DCI_CTRL_CODE:
		psy_diag_dci_ctrl(body, blen);
		break;
	case PSY_DCI_EXHDR_RSP_CODE:
	case PSY_DCI_DELAY_RSP_CODE:
		psy_diag_dci_rsp(body, blen);
		break;
	default:
		atomic64_inc(&psy.st_bad);
		break;
	}
}

/*
 * Reassemble the remote DCI byte stream (same semantics as
 * diag_process_remote_dci_read_data): a transfer can hold many packets and a
 * packet can span transfers.
 */
static void psy_diag_dci_feed(const u8 *buf, u32 len)
{
	unsigned long flags;

	spin_lock_irqsave(&psy.dci_rx_lock, flags);
	while (len) {
		u32 total, need, take;

		if (!psy.dci_partial_len && len >= PSY_DCI_HDR_LEN) {
			if (buf[0] != 0x7e || buf[1] != 0x01) {
				/* resync on next start byte */
				const u8 *p = memchr(buf + 1, 0x7e,
						     len - 1);

				atomic64_inc(&psy.st_bad);
				if (!p)
					break;
				len -= p - buf;
				buf = p;
				continue;
			}
			total = PSY_DCI_HDR_LEN + psy_le16(buf + 2);
			if (total > PSY_DCI_MAX_PKT ||
			    psy_le16(buf + 2) == 0) {
				atomic64_inc(&psy.st_bad);
				buf++;
				len--;
				continue;
			}
			if (len >= total) {
				psy_diag_dci_dispatch(buf, total);
				buf += total;
				len -= total;
				continue;
			}
			/* packet continues in next transfer */
			memcpy(psy.dci_partial, buf, len);
			psy.dci_partial_len = len;
			psy.dci_partial_total = total;
			atomic64_inc(&psy.st_partial);
			break;
		}

		/* accumulate into the partial buffer */
		if (!psy.dci_partial_total) {
			need = PSY_DCI_HDR_LEN - psy.dci_partial_len;
			take = min_t(u32, need, len);
			memcpy(psy.dci_partial + psy.dci_partial_len,
			       buf, take);
			psy.dci_partial_len += take;
			buf += take;
			len -= take;
			if (psy.dci_partial_len < PSY_DCI_HDR_LEN)
				break;
			if (psy.dci_partial[0] != 0x7e ||
			    psy.dci_partial[1] != 0x01 ||
			    psy_le16(psy.dci_partial + 2) == 0) {
				/* drop one byte and resync later */
				atomic64_inc(&psy.st_bad);
				memmove(psy.dci_partial,
					psy.dci_partial + 1,
					psy.dci_partial_len - 1);
				psy.dci_partial_len--;
				if (psy.dci_partial_len == 0)
					continue;
				continue;
			}
			total = PSY_DCI_HDR_LEN +
				psy_le16(psy.dci_partial + 2);
			if (total > PSY_DCI_MAX_PKT) {
				atomic64_inc(&psy.st_bad);
				psy.dci_partial_len = 0;
				continue;
			}
			psy.dci_partial_total = total;
		}
		need = psy.dci_partial_total - psy.dci_partial_len;
		take = min_t(u32, need, len);
		memcpy(psy.dci_partial + psy.dci_partial_len, buf, take);
		psy.dci_partial_len += take;
		buf += take;
		len -= take;
		if (psy.dci_partial_len < psy.dci_partial_total)
			break;
		psy_diag_dci_dispatch(psy.dci_partial,
				      psy.dci_partial_total);
		psy.dci_partial_len = 0;
		psy.dci_partial_total = 0;
	}
	spin_unlock_irqrestore(&psy.dci_rx_lock, flags);
}

static void psy_diag_dci_mask_work_fn(struct work_struct *work)
{
	bool used[16];
	bool evt;
	unsigned long flags;
	int i;

	spin_lock_irqsave(&psy.dci_lock, flags);
	for (i = 0; i < 16; i++)
		used[i] = psy.dci_logmask_used[i];
	evt = psy.dci_evtmask_used;
	spin_unlock_irqrestore(&psy.dci_lock, flags);

	psy_diag_dci_send_handshake_once();
	for (i = 0; i < 16; i++)
		if (used[i])
			psy_diag_send_dci_logmask_nib(i);
	if (evt)
		psy_diag_send_dci_evtmask();
}

static void psy_diag_dci_stats(void)
{
	u64 xfer = atomic64_read(&psy.st_xfer);

	if (!(xfer & 0x1f))
		pr_info("%s: DCI xfer=%llu bytes=%llu pkts=%llu logs=%llu evts=%llu ldrop=%llu edrop=%llu ctrl=%llu ext=%llu rsp=%llu bad=%llu part=%llu qdrop=%d\n",
			PSY_DRV_NAME, xfer,
			atomic64_read(&psy.st_bytes),
			atomic64_read(&psy.st_pkts),
			atomic64_read(&psy.st_logs),
			atomic64_read(&psy.st_events),
			atomic64_read(&psy.st_logdrop),
			atomic64_read(&psy.st_evtdrop),
			atomic64_read(&psy.st_ctrl),
			atomic64_read(&psy.st_ext),
			atomic64_read(&psy.st_rsp),
			atomic64_read(&psy.st_bad),
			atomic64_read(&psy.st_partial),
			atomic_read(&psy.rx_dropped));
	if (!(xfer & 0x1f) && (atomic64_read(&psy.st_rsp) ||
			       atomic64_read(&psy.st_rsp_ok)))
		pr_info("%s: DCI rsp=%llu ok=%llu drop=%llu\n",
			PSY_DRV_NAME,
			atomic64_read(&psy.st_rsp),
			atomic64_read(&psy.st_rsp_ok),
			atomic64_read(&psy.st_rsp_drop));
}

static void psy_diag_dl_cb(struct mhi_device *mhi_dev,
			   struct mhi_result *result)
{
	struct sk_buff *skb = result->buf_addr;
	unsigned int len;
	bool dci = psy_diag_is_dci(mhi_dev);

	if (!skb)
		return;

	if (result->transaction_status &&
	    result->transaction_status != -EOVERFLOW) {
		kfree_skb(skb);
		pr_info_ratelimited("%s: %s dl err=%d\n", PSY_DRV_NAME,
				    dci ? "DCI" : "DIAG",
				    result->transaction_status);
		schedule_work(&psy.rx_refill);
		return;
	}

	len = min_t(unsigned int, result->bytes_xferd, PSY_DIAG_MTU);
	if (len) {
		if (dci) {
			atomic64_inc(&psy.st_xfer);
			atomic64_add(len, &psy.st_bytes);
			psy_diag_dci_feed(skb->data, len);
			psy_diag_dci_stats();
		} else {
			/*
			 * Modem DIAG responses have no CAF type header;
			 * libdiag's read parser switches on the first u32,
			 * so wrap them as type 0x80.
			 */
			psy_diag_enqueue_typed(skb->data, len, 0x80);
		}
	}

	kfree_skb(skb);
	schedule_work(&psy.rx_refill);
}

static void psy_diag_status_cb(struct mhi_device *mhi_dev,
			       enum mhi_callback cb)
{
	switch (cb) {
	case MHI_CB_FATAL_ERROR:
	case MHI_CB_SYS_ERROR:
		pr_warn("%s: MHI %s\n", PSY_DRV_NAME,
			cb == MHI_CB_FATAL_ERROR ? "fatal error" : "sys error");
		break;
	case MHI_CB_EE_MISSION_MODE:
		schedule_work(&psy.rx_refill);
		break;
	default:
		break;
	}
}

static bool psy_diag_is_dci(struct mhi_device *mhi_dev)
{
	return mhi_dev->ul_chan_id == 26 || mhi_dev->dl_chan_id == 27;
}

static int psy_diag_probe(struct mhi_device *mhi_dev,
			  const struct mhi_device_id *id)
{
	int ret;
	int free;
	bool dci = psy_diag_is_dci(mhi_dev);

	dev_info(&mhi_dev->dev, "%s: probe %s ul=%d dl=%d\n", PSY_DRV_NAME,
		 id->chan, mhi_dev->ul_chan_id, mhi_dev->dl_chan_id);

	if (!mhi_dev->ul_chan || !mhi_dev->dl_chan)
		return -ENODEV;

	mhi_dev->dev.driver_data = NULL;
	ret = mhi_prepare_for_transfer(mhi_dev);
	if (ret) {
		dev_err(&mhi_dev->dev, "%s: prepare failed %d\n",
			PSY_DRV_NAME, ret);
		return ret;
	}

	if (dci) {
		unsigned long flags;

		spin_lock_irqsave(&psy.dci_rx_lock, flags);
		psy.dci_partial_len = 0;
		psy.dci_partial_total = 0;
		spin_unlock_irqrestore(&psy.dci_rx_lock, flags);
		WRITE_ONCE(psy.mhi_dci, mhi_dev);
		WRITE_ONCE(psy.dci_prepared, true);
	} else {
		WRITE_ONCE(psy.mhi_diag, mhi_dev);
		WRITE_ONCE(psy.prepared, true);
	}

	free = mhi_get_free_desc_count(mhi_dev, DMA_FROM_DEVICE);
	dev_info(&mhi_dev->dev, "%s: ready (%s), dl free desc=%d\n",
		 PSY_DRV_NAME, dci ? "DCI" : "DIAG", free);
	schedule_work(&psy.rx_refill);
	if (dci)
		psy_diag_dci_send_handshake_once();
	return 0;
}

static void psy_diag_remove(struct mhi_device *mhi_dev)
{
	bool dci = psy_diag_is_dci(mhi_dev);

	dev_info(&mhi_dev->dev, "%s: remove (%s)\n", PSY_DRV_NAME,
		 dci ? "DCI" : "DIAG");
	if (dci) {
		WRITE_ONCE(psy.dci_prepared, false);
		cancel_work_sync(&psy.dci_mask_work);
		mhi_unprepare_from_transfer(mhi_dev);
		WRITE_ONCE(psy.mhi_dci, NULL);
		WRITE_ONCE(psy.dci_handshake_sent, false);
	} else {
		WRITE_ONCE(psy.prepared, false);
		cancel_work_sync(&psy.rx_refill);
		mhi_unprepare_from_transfer(mhi_dev);
		WRITE_ONCE(psy.mhi_diag, NULL);
	}
	wake_up_interruptible(&psy.rx_wq);
}

static ssize_t psy_diag_read(struct file *file, char __user *buf,
			     size_t count, loff_t *ppos)
{
	struct psy_rx_packet *pkt;
	unsigned long flags;
	size_t len, copied;
	int ret;

	if (!count)
		return 0;

	for (;;) {
		spin_lock_irqsave(&psy.rx_lock, flags);
		pkt = list_first_entry_or_null(&psy_rx_list,
					       struct psy_rx_packet, node);
		if (pkt) {
			list_del(&pkt->node);
			WRITE_ONCE(psy.rx_count, psy.rx_count - 1);
		}
		spin_unlock_irqrestore(&psy.rx_lock, flags);

		if (pkt) {
			len = pkt->len;
			copied = min(len, count);
			ret = copy_to_user(buf, pkt->data, copied) ?
				-EFAULT : (int)copied;
			if (copied < len)
				pr_warn_ratelimited("%s: rx packet truncated (%zu/%zu)\n",
						    PSY_DRV_NAME, copied, len);
			kfree(pkt);
			return ret;
		}
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		if (signal_pending(current))
			return -ERESTARTSYS;
		ret = wait_event_interruptible(psy.rx_wq,
					       !list_empty_careful(&psy_rx_list) ||
					       !READ_ONCE(psy.prepared));
		if (ret)
			return ret;
		if (!READ_ONCE(psy.prepared) && list_empty_careful(&psy_rx_list))
			return -ENODEV;
	}
}

static int psy_diag_debug = 1;
module_param(psy_diag_debug, int, 0644);
MODULE_PARM_DESC(psy_diag_debug, "Log /dev/diag write framing (0/1)");

static atomic_t psy_diag_wr_logs = ATOMIC_INIT(0);

/*
 * libdiag's /dev/diag transport (diag_lsm_comm_write) expects write()
 * to return 0 on success, except for mask-update frames (type 0x40)
 * where it expects the 1001 (0x3e9) status code instead of the byte
 * count, mirroring what its socket transport returns.
 */
static ssize_t psy_diag_write_ret(u32 wtype, size_t count)
{
	if (wtype == 0x40)
		return 1001;
	return 0;
}

static ssize_t psy_diag_write(struct file *file, const char __user *buf,
			      size_t count, loff_t *ppos)
{
	struct sk_buff *skb;
	struct mhi_device *mhi_dev;
	u8 head[48];
	size_t hlen;
	u32 wtype;
	int ret;
	size_t len, hdr = 4;

	if (!count)
		return 0;
	if (count > PSY_DIAG_MTU)
		return -EMSGSIZE;

	mhi_dev = READ_ONCE(psy.mhi_diag);
	if (!mhi_dev || !READ_ONCE(psy.prepared))
		return -ENODEV;

	if (copy_from_user(&wtype, buf, sizeof(wtype)))
		return -EFAULT;
	/*
	 * CAF diagchar write framing (see stock diagchar_write):
	 *   first u32 type, then the request/payload.
	 *   0x80 = DIAG submission: payload starts with 4-byte DIAG header
	 *          (cmd len); strip all 8 bytes before the modem sees it.
	 *   0x20 = apps request for a peripheral (DCI/HDLC,...): strip the
	 *          u32 type only and forward on the DIAG channel.
	 *   0x40 = mask update for the modem; forward on the DIAG channel.
	 *   0x01/0x10 = local msg/log records, nothing to forward.
	 */
	if (psy_diag_debug && atomic_inc_return(&psy_diag_wr_logs) <= 200) {
		hlen = min_t(size_t, count, sizeof(head));
		if (!copy_from_user(head, buf, hlen))
			pr_info("%s: write type=%#x len=%zu head=%*phN\n",
				PSY_DRV_NAME, wtype, count, (int)hlen, head);
	}

	switch (wtype) {
	case 0x80:
		hdr = 8;
		break;
	case 0x40: {
		/*
		 * libdiag DCI_DATA_TYPE framing (stock diagchar):
		 *   [u32 0x40][u32 kind]...
		 * kind == -1 log mask:   [client][set_mask][count][u16 codes...]
		 * kind == -2 event mask: [client][set_mask][count][u32 ids...]
		 * kind > 0 packet request (stock diag_process_dci_pkt_rsp):
		 *   [u32 uid][u32 client_id][command bytes...]
		 * Log codes are u16 (equip=code>>12, item=code&0xfff),
		 * event ids are u32, set_mask==0 clears bits.
		 */
		u32 *req;
		u32 kind, set_mask, cnt, i;
		bool dirty[16] = {};
		bool evt_dirty = false;
		unsigned long flags;

		if (count < 12)
			return psy_diag_write_ret(wtype, count);
		req = kmalloc(count, GFP_KERNEL);
		if (!req)
			return -ENOMEM;
		if (copy_from_user(req, buf, count)) {
			kfree(req);
			return -EFAULT;
		}
		kind = req[1];
		if ((s32)kind > 0) {
			/*
			 * DCI packet request to modem: 0x93 frame with tag.
			 * Off by default: stock diagchar only forwards commands
			 * registered in its command table and filters mask-style
			 * commands; a malformed request must not reach the modem.
			 */
			u32 uid = req[1], client = req[2];
			size_t dlen = count - 12;
			u8 *fr;
			u32 tag;
			int err;

			kfree(req);
			if (!psy_diag_fwd_req)
				return -EOPNOTSUPP;
			if (!dlen || dlen + 10 > PSY_DIAG_MTU)
				return -EINVAL;
			tag = psy_diag_dci_req_add(uid, client);
			if (!tag)
				return -ENOMEM;
			fr = kmalloc(dlen + 10, GFP_KERNEL);
			if (!fr) {
				psy_diag_dci_req_del(tag);
				return -ENOMEM;
			}
			fr[0] = 0x7e;
			fr[1] = 0x01;
			fr[2] = (dlen + 5) & 0xff;
			fr[3] = ((dlen + 5) >> 8) & 0xff;
			fr[4] = PSY_DCI_EXHDR_RSP_CODE;
			fr[5] = tag & 0xff;
			fr[6] = (tag >> 8) & 0xff;
			fr[7] = (tag >> 16) & 0xff;
			fr[8] = (tag >> 24) & 0xff;
			if (copy_from_user(fr + 9, buf + 12, dlen)) {
				kfree(fr);
				psy_diag_dci_req_del(tag);
				return -EFAULT;
			}
			fr[dlen + 9] = 0x7e;
			err = psy_diag_send_dci_frame(fr, dlen + 10);
			kfree(fr);
			if (err) {
				psy_diag_dci_req_del(tag);
				return err;
			}
			return psy_diag_write_ret(wtype, count);
		}
		if (count < 20) {
			kfree(req);
			return psy_diag_write_ret(wtype, count);
		}
		set_mask = req[3];
		cnt = req[4];
		if (kind == 0xffffffffu) {
			if (cnt > (count - 20) / 2)
				cnt = (count - 20) / 2;
			spin_lock_irqsave(&psy.dci_lock, flags);
			for (i = 0; i < cnt; i++) {
				u16 code = ((const u16 *)(req + 5))[i];
				u32 nib = (code >> 12) & 0xf;
				u32 bit = code & 0xfff;
				u8 m = 1u << (bit & 7);

				if (set_mask)
					psy.dci_logmask[nib][bit >> 3] |= m;
				else
					psy.dci_logmask[nib][bit >> 3] &= ~m;
				psy.dci_logmask_used[nib] = true;
				dirty[nib] = true;
			}
			spin_unlock_irqrestore(&psy.dci_lock, flags);
			psy_diag_dci_send_handshake_once();
			for (i = 0; i < 16; i++)
				if (dirty[i])
					psy_diag_send_dci_logmask_nib(i);
		} else if (kind == 0xfffffffeu) {
			if (cnt > (count - 20) / 4)
				cnt = (count - 20) / 4;
			spin_lock_irqsave(&psy.dci_lock, flags);
			for (i = 0; i < cnt; i++) {
				u32 eid = req[5 + i];
				u32 byte = eid >> 3;
				u8 m = 1u << (eid & 7);

				if (byte >= 512)
					continue;
				if (set_mask)
					psy.dci_evtmask[byte] |= m;
				else
					psy.dci_evtmask[byte] &= ~m;
				psy.dci_evtmask_used = true;
				evt_dirty = true;
			}
			spin_unlock_irqrestore(&psy.dci_lock, flags);
			psy_diag_dci_send_handshake_once();
			if (evt_dirty)
				psy_diag_send_dci_evtmask();
		}
		kfree(req);
		return psy_diag_write_ret(wtype, count);
	}
	case 0x41:
		/* Debug: send raw bytes (after the u32 type) on the DCI UL. */
		if (count > 4 && READ_ONCE(psy.mhi_dci) && READ_ONCE(psy.dci_prepared)) {
			u8 *tmp = kmalloc(count - 4, GFP_KERNEL);

			if (!tmp)
				return -ENOMEM;
			if (copy_from_user(tmp, buf + 4, count - 4)) {
				kfree(tmp);
				return -EFAULT;
			}
			ret = psy_diag_send_dci_frame(tmp, count - 4);
			kfree(tmp);
			return ret ? ret : psy_diag_write_ret(wtype, count);
		}
		return psy_diag_write_ret(wtype, count);
	case 0x20:
		hdr = 4;
		break;
	default:
		/* Local message/log/event records: accept and drop. */
		return psy_diag_write_ret(wtype, count);
	}
	if (count <= hdr)
		return psy_diag_write_ret(wtype, count);

	skb = alloc_skb(count - hdr, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	if (copy_from_user(skb_put(skb, count - hdr),
			   buf + hdr, count - hdr)) {
		kfree_skb(skb);
		return -EFAULT;
	}

	len = skb->len;
	ret = mhi_queue_skb(mhi_dev, DMA_TO_DEVICE, skb, len, MHI_EOT);
	if (ret) {
		kfree_skb(skb);
		return ret;
	}
	return psy_diag_write_ret(wtype, count);
}

static __poll_t psy_diag_poll(struct file *file, poll_table *wait)
{
	__poll_t mask = 0;

	poll_wait(file, &psy.rx_wq, wait);
	if (!list_empty_careful(&psy_rx_list))
		mask |= EPOLLIN | EPOLLRDNORM;
	if (READ_ONCE(psy.prepared))
		mask |= EPOLLOUT | EPOLLWRNORM;
	return mask;
}

static void psy_diag_dump_arg(const char *what, unsigned int cmd,
			      const void *kbuf, size_t len)
{
	const u8 *p = kbuf;
	size_t n = min_t(size_t, len, 32);
	char line[3 * 32 + 1];
	int i, off = 0;

	for (i = 0; i < n && off < sizeof(line) - 4; i++)
		off += scnprintf(line + off, sizeof(line) - off, "%02x ", p[i]);
	if (!off)
		line[0] = '\0';
	pr_info_ratelimited("%s: ioctl %s cmd=%u len=%zu arg=%s\n",
			    PSY_DRV_NAME, what, cmd, len, line);
}

/*
 * Answer the "sync masks" request (ioctl 45): libdiag's read thread expects
 * three control packets, each starting with a u32 type:
 *   1 = message mask update
 *   2 = log mask update
 *   4 = event mask update
 * Once all three are seen it finishes Diag_LSM_Init's do_mask_sync().
 */
static void psy_diag_inject_mask_sync(void)
{
	struct {
		u32 type;
		u8 payload[13];
	} __packed msg;
	struct {
		u32 type;
		u8 payload[6];
	} __packed log;
	struct {
		u32 type;
		u8 payload[416];
	} __packed *evt;

	msg.type = 1;
	memset(msg.payload, 0, sizeof(msg.payload));

	log.type = 2;
	log.payload[0] = 0x00;		/* log code */
	log.payload[1] = 0x08;		/* mask bits: one byte */
	log.payload[2] = 0x00;
	log.payload[3] = 0x00;
	log.payload[4] = 0x00;
	log.payload[5] = 0x00;		/* mask byte */

	evt = kzalloc(sizeof(*evt), GFP_KERNEL);
	if (!evt) {
		psy_diag_enqueue_rx(&msg, sizeof(msg));
		psy_diag_enqueue_rx(&log, sizeof(log));
		return;
	}
	evt->type = 4;

	psy_diag_enqueue_rx(&msg, sizeof(msg));
	psy_diag_enqueue_rx(&log, sizeof(log));
	psy_diag_enqueue_rx(evt, sizeof(*evt));
	kfree(evt);
}

static long psy_diag_ioctl(struct file *file, unsigned int cmd,
			   unsigned long arg)
{
	u8 kbuf[64] = {};
	u32 val32 = 0;
	u16 val16 = 0;
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case PSY_DIAG_IOCTL_REGISTER_CMD:
	case PSY_DIAG_IOCTL_DEREGISTER_CMD:
	case PSY_DIAG_IOCTL_DEINIT:
		if (arg && copy_from_user(kbuf, uarg, min_t(size_t,
				sizeof(kbuf), 48)))
			return -EFAULT;
		psy_diag_dump_arg("reg/dereg", cmd, kbuf, 48);
		return 0;

	case PSY_DIAG_IOCTL_SWITCH_LOGGING_NEW:
		if (!arg || copy_from_user(kbuf, uarg, 24))
			return -EFAULT;
		psy_diag_dump_arg("switch_logging", cmd, kbuf, 24);
		memcpy(&val32, kbuf, sizeof(val32));
		psy.logging_mode = val32;
		memcpy(&val32, kbuf + 4, sizeof(val32));
		psy.peripheral_mask = val32;
		pr_info("%s: logging mode requested: %u periph=0x%x\n",
			PSY_DRV_NAME, psy.logging_mode, psy.peripheral_mask);
		return 0;

	case PSY_DIAG_IOCTL_GET_SSID:
		/* Returns a non-zero u16 "ssid" to indicate success. */
		val16 = 1;
		if (arg && copy_to_user(uarg, &val16, sizeof(val16)))
			return -EFAULT;
		return 0;

	case PSY_DIAG_IOCTL_DCI_RELEASE:
	case PSY_DIAG_IOCTL_DCI_SUPPORT:
	case PSY_DIAG_IOCTL_DCI_REGISTER:
	case PSY_DIAG_IOCTL_DCI_HEALTH_STATS:
	case PSY_DIAG_IOCTL_GET_LOG_STATUS:
	case PSY_DIAG_IOCTL_GET_EVENT_STATUS:
	case PSY_DIAG_IOCTL_DISABLE_LOGS:
	case PSY_DIAG_IOCTL_DISABLE_EVENTS:
	case PSY_DIAG_IOCTL_GET_DEBUG_ALL_MASK:
	case PSY_DIAG_IOCTL_QUERY_DEBUG_ALL_MASK:
		if (arg && copy_from_user(kbuf, uarg, 16) == 0)
			psy_diag_dump_arg("query", cmd, kbuf, 16);
		return 0;

	case PSY_DIAG_IOCTL_GET_REMOTE_MASK:
		/*
		 * libdiag expects a u16 remote-device mask.  Bit 0 (the
		 * modem) is enough to make diag_lsm_dci_init and
		 * diag_switch_logging take the remote path.
		 */
		val16 = 1;
		if (arg && copy_to_user(uarg, &val16, sizeof(val16)))
			return -EFAULT;
		return 0;

	case PSY_DIAG_IOCTL_REAL_TIME:
		if (arg && copy_from_user(kbuf, uarg, 8) == 0)
			psy_diag_dump_arg("real_time", cmd, kbuf, 8);
		return 0;

	case PSY_DIAG_IOCTL_GET_REAL_TIME_STATUS:
		if (arg && copy_from_user(kbuf, uarg, 8) == 0)
			psy_diag_dump_arg("rt_status", cmd, kbuf, 8);
		return 0;

	case PSY_DIAG_IOCTL_BUF_TX_MODE:
		if (arg && copy_from_user(kbuf, uarg, 4) == 0)
			psy_diag_dump_arg("buf_tx_mode", cmd, kbuf, 4);
		return 0;

	case PSY_DIAG_IOCTL_BUF_DRAIN:
		if (arg && copy_from_user(kbuf, uarg, 1) == 0)
			psy_diag_dump_arg("buf_drain", cmd, kbuf, 1);
		return 0;

	case PSY_DIAG_IOCTL_REGISTER_CALLBACK:
		val32 = 0;
		if (arg && copy_to_user(uarg, &val32, sizeof(val32)))
			return -EFAULT;
		return 0;

	case PSY_DIAG_IOCTL_HDLC_TOGGLE:
	case PSY_DIAG_IOCTL_HDLC_TOGGLE_MDM:
		if (arg && copy_from_user(kbuf, uarg, 1) == 0)
			psy_diag_dump_arg("hdlc_toggle", cmd, kbuf, 1);
		return 0;

	case PSY_DIAG_IOCTL_SYNC_MASKS:
		psy_diag_inject_mask_sync();
		return 0;

	case PSY_DIAG_IOCTL_SWITCH_LOGGING_LEGACY:
		/*
		 * Old 12-byte logging mode ioctl.  Report it unsupported so
		 * libdiag falls back to the modern cmd 7 path.
		 */
		if (arg && copy_from_user(kbuf, uarg, 12) == 0)
			psy_diag_dump_arg("legacy_logging", cmd, kbuf, 12);
		return -EOPNOTSUPP;

	case PSY_DIAG_IOCTL_HW_ACCEL_OP1:
	case PSY_DIAG_IOCTL_HW_ACCEL_OP2:
		return -EOPNOTSUPP;

	default:
		pr_info_ratelimited("%s: unknown ioctl %u arg=%#lx\n",
				    PSY_DRV_NAME, cmd, arg);
		return -ENOTTY;
	}
}

static int psy_diag_open(struct inode *inode, struct file *file)
{
	pr_info("%s: opened by %s/%d\n", PSY_DRV_NAME, current->comm,
		task_pid_nr(current));
	/*
	 * libdiag's read thread is started right after open() and
	 * Diag_LSM_Init then waits in do_mask_sync() for the three mask
	 * update messages (msg/log/event, types 1/2/4) to arrive; stock
	 * diagchar pushes them to a newly opened client.  Seed them here
	 * so the sync completes without waiting on the modem.
	 */
	psy_diag_inject_mask_sync();
	return 0;
}

static int psy_diag_release(struct inode *inode, struct file *file)
{
	return 0;
}

static const struct file_operations psy_diag_fops = {
	.owner		= THIS_MODULE,
	.open		= psy_diag_open,
	.release	= psy_diag_release,
	.read		= psy_diag_read,
	.write		= psy_diag_write,
	.poll		= psy_diag_poll,
	.unlocked_ioctl	= psy_diag_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl	= psy_diag_ioctl,
#endif
	.llseek		= noop_llseek,
};

static struct miscdevice psy_diag_misc = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "diag",
	.fops	= &psy_diag_fops,
	.mode	= 0660,
};

static const struct mhi_device_id psy_diag_mhi_ids[] = {
	{ .chan = "DIAG" },
	{ .chan = "DCI" },
	{},
};

static struct mhi_driver psy_diag_mhi_driver = {
	.id_table	= psy_diag_mhi_ids,
	.probe		= psy_diag_probe,
	.remove		= psy_diag_remove,
	.ul_xfer_cb	= psy_diag_ul_cb,
	.dl_xfer_cb	= psy_diag_dl_cb,
	.status_cb	= psy_diag_status_cb,
	.driver		= {
		.name	= PSY_DRV_NAME,
	},
};

static void psy_diag_free_rx(void)
{
	struct psy_rx_packet *pkt, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&psy.rx_lock, flags);
	list_for_each_entry_safe(pkt, tmp, &psy_rx_list, node) {
		list_del(&pkt->node);
		kfree(pkt);
	}
	WRITE_ONCE(psy.rx_count, 0);
	spin_unlock_irqrestore(&psy.rx_lock, flags);
}

int psyche_diag_core_init(void)
{
	int ret;

	spin_lock_init(&psy.rx_lock);
	spin_lock_init(&psy.dci_lock);
	spin_lock_init(&psy.dci_rx_lock);
	init_waitqueue_head(&psy.rx_wq);
	INIT_WORK(&psy.rx_refill, psy_diag_rx_refill);
	INIT_WORK(&psy.dci_mask_work, psy_diag_dci_mask_work_fn);
	psy.dci_partial = kzalloc(PSY_DCI_MAX_PKT, GFP_KERNEL);
	if (!psy.dci_partial)
		return -ENOMEM;

	ret = misc_register(&psy_diag_misc);
	if (ret) {
		pr_err("%s: misc_register failed %d\n", PSY_DRV_NAME, ret);
		kfree(psy.dci_partial);
		psy.dci_partial = NULL;
		return ret;
	}

	ret = mhi_driver_register(&psy_diag_mhi_driver);
	if (ret) {
		pr_err("%s: mhi_driver_register failed %d\n", PSY_DRV_NAME, ret);
		misc_deregister(&psy_diag_misc);
		kfree(psy.dci_partial);
		psy.dci_partial = NULL;
		return ret;
	}

	pr_info("%s: /dev/diag registered\n", PSY_DRV_NAME);
	return 0;
}

void psyche_diag_core_exit(void)
{
	mhi_driver_unregister(&psy_diag_mhi_driver);
	cancel_work_sync(&psy.rx_refill);
	cancel_work_sync(&psy.dci_mask_work);
	misc_deregister(&psy_diag_misc);
	psy_diag_free_rx();
	kfree(psy.dci_partial);
	psy.dci_partial = NULL;
	pr_info("%s: unloaded\n", PSY_DRV_NAME);
}

