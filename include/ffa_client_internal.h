#ifndef FFA_CLIENT_INTERNAL_H
#define FFA_CLIENT_INTERNAL_H

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/arm_ffa.h>
#include <linux/uuid.h>
#include <linux/errno.h>
#include <linux/completion.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/scatterlist.h>
#include <linux/types.h>
#include <linux/wait.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/device.h>
#include <linux/delay.h>

/* Application-level message payload protocol for Direct messaging v2 */
#define FFA_REF2_REQUEST_MAGIC		0x4c4e5832ULL
#define FFA_REF2_OPCODE_XOR		0x1ULL
#define FFA_REF2_RESPONSE_MAGIC		0x53505232ULL
#define FFA_REF2_XOR_MASK		0xa5a5a5a5a5a5a5a5ULL
#define FFA_REF2_STATUS_OK		0x0ULL

#define FFA_REF2_SEQUENCE_NO		0x1ULL

struct ffa_ref_indirect_msg {
	u32 magic;
	u32 opcode;
	u32 sequence;
	u32 count;

	u64 values[4];
};

struct ffa_ref_indirect_ctx {
	struct completion response_ready;

	struct ffa_ref_indirect_msg response;

	bool registered;
	bool received;
};

struct ffa_ref_sp_mem_ctx {
	struct page *shared_page;
	u64 g_handle;
	u64 tag;

	bool share_active;
	bool borrower_relenquished;
};

struct ffa_client_ctx {
	struct ffa_device *ffa_dev;

	struct ffa_ref_indirect_ctx ind_ctx;

	struct ffa_ref_sp_mem_ctx mem_ctx;
};

int ffa_direct_msg_test(struct ffa_device *ffa_dev);

int ffa_direct_msg2_test(struct ffa_device *ffa_dev);

int ffa_indirect_msg_test(struct ffa_device *ffa_dev);

void ffa_indirect_msg_remove(struct ffa_device *ffa_dev);

void ffa_ref_sched_recv_cb(u16 vcpu, bool is_per_vcpu, void *cb_data);

int ffa_ref_notification_complete_test(struct ffa_device *ffa_dev);

int scratchpad(void **page, struct ffa_device *ffa_dev);

void ffa_memory_cleanup(struct ffa_device *ffa_dev);

void print_payload(void *page, struct ffa_device *ffa_dev);

#endif
