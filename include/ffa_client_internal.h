#ifndef FFA_CLIENT_INTERNAL_H
#define FFA_CLIENT_INTERNAL_H

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/arm_ffa.h>
#include <linux/uuid.h>
#include <linux/errno.h>
#include <linux/completion.h>
#include <linux/jiffies.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/wait.h>
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/device.h>
#include <linux/delay.h>


int ffa_direct_msg_test(struct ffa_device *ffa_dev);

int ffa_direct_msg2_test(struct ffa_device *ffa_dev);

int ffa_indirect_msg_test(struct ffa_device *ffa_dev);

void ffa_indirect_msg_remove(struct ffa_device *ffa_dev);

void ffa_ref_sched_recv_cb(u16 vcpu, bool is_per_vcpu, void *cb_data);

int ffa_ref_notification_complete_test(struct ffa_device *ffa_dev);

#endif
