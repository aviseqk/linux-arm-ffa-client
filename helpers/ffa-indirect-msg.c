#include "ffa_client_internal.h"

#define FFA_REF_INDIRECT_REQUEST_MAGIC		0x494e4431U
#define FFA_REF_INDIRECT_RESPONSE_MAGIC		0x494e4432U
#define FFA_REF_INDIRECT_OPCODE_XOR		1U
#define FFA_REF_INDIRECT_STATUS_OK		0U

#define FFA_REF_INDIRECT_XOR_MASK		0xa5a5a5a5a5a5a5a5ULL

#define FFA_SP_INDIRECT_RESP_TIMEOUT		msecs_to_jiffies(5000)





/* framework Rx-buffer-full callback API */
static void ffa_ref_fwk_rx_callback( int notify_id, void *cb_data, void *buf)
{
	pr_info("ffa_ref_fwk_rx_callback: framework RX callback entered, notify_id=%d\n",notify_id);

	struct ffa_ref_indirect_ctx *ctx = cb_data;

	if (notify_id != 0)
		return;

	memcpy(&ctx->response, buf, sizeof(ctx->response));

	ctx->received = true;
	
	pr_info("ffa_ref_fwk_rx_callback(): response copied and validated: calling complete()\n");
	complete(&ctx->response_ready);
}

int ffa_indirect_msg_test(struct ffa_device *ffa_dev)
{
	const struct ffa_msg_ops *msg_ops;
	const struct ffa_notifier_ops *notifier_ops;

	struct ffa_client_ctx* client_ctx;
	struct ffa_ref_indirect_ctx* ctx;
	struct ffa_ref_indirect_msg request = {
		.magic = FFA_REF_INDIRECT_REQUEST_MAGIC,
		.opcode = FFA_REF_INDIRECT_OPCODE_XOR,
		.sequence = 0x42,
		.count = 4,
		.values = {
			0x0123456789abcdefULL,
			0xfedcba9876543210ULL,
			0x8000000000000000ULL,
			0xdeadbeefcafebabeULL,
		},
	};

	int ret;
	
	if (!ffa_dev->ops || !ffa_dev->ops->msg_ops || !ffa_dev->ops->notifier_ops)
		return -EOPNOTSUPP;

	client_ctx = ffa_dev_get_drvdata(ffa_dev);
	ctx = &client_ctx->ind_ctx;

	msg_ops = ffa_dev->ops->msg_ops;
	notifier_ops = ffa_dev->ops->notifier_ops;

	if (!msg_ops->indirect_send ||
		!notifier_ops->fwk_notify_request ||
		!notifier_ops->fwk_notify_relinquish) {
		dev_err(&ffa_dev->dev,
				"Required FF-A messaging operations unavailable\n");
		return -EOPNOTSUPP;
	}

	init_completion(&ctx->response_ready);

	// register for the Rx-Buffer-Full framework notification
	ret = notifier_ops->fwk_notify_request(ffa_dev, 
			ffa_ref_fwk_rx_callback,
			ctx, 0);

	if (ret) {
		dev_err(&ffa_dev->dev, "Framework notification registration failed: %d\n", ret);
		return ret;
	}

	// TODO: implement this properly
	ret = notifier_ops->sched_recv_cb_register(ffa_dev,
			ffa_ref_sched_recv_cb, ffa_dev);

	if (ret) {
		dev_err(&ffa_dev->dev, "Failed to register scheduler callback: %d\n", ret);
		//kfree(ctx);
		return ret;
	}

	ctx->registered = true;
	//ffa_dev_set_drvdata(ffa_dev, ctx);

	dev_info(&ffa_dev->dev, "Sending indirect FF-A request to SP\n");

	// call to do the Linux Tx-Buffer -> SP Rx-Buffer, and the FF-A core creates the parition-message header itself
	ret = msg_ops->indirect_send(ffa_dev, &request, sizeof(request));
	if (ret) {
		dev_err(&ffa_dev->dev,
				"FFA_MSG_SEND2 Failed: %d\n", ret);
		goto unregister;
	}
	

	/* INFO: FF-A Indirect messaging is asynchronous, so response by SP won't be immediate 
	 * we can wait for the SP's response using the Linux's Rx Buffer, till a timeout duration */

	if (!wait_for_completion_timeout(&ctx->response_ready, FFA_SP_INDIRECT_RESP_TIMEOUT)) {
		dev_err(&ffa_dev->dev,
				"Timed out waiting for indirect msg response\n");

		// NOTE: kept the context and callback registered so that a late response cannot access freed callback state
		return -ETIMEDOUT;
	}

	if (!ctx->received) {
		ret = -EPROTO;
		goto unregister;
	}

	dev_info(&ffa_dev->dev, "completion wait returned\n");

	/* reaching here in execution means a valid response was received, lets validate it */
	if (ctx->response.magic != FFA_REF_INDIRECT_RESPONSE_MAGIC ||
		ctx->response.opcode != FFA_REF_INDIRECT_STATUS_OK ||
		ctx->response.sequence != request.sequence ||
		ctx->response.count != request.count) {
		dev_err(&ffa_dev->dev, "Invalid Indirect Response Header\n");
		dev_info(&ffa_dev->dev,
			"magic: %u opcode: %u sequence: %u count: %u\n",
			ctx->response.magic, ctx->response.opcode,
			ctx->response.sequence, ctx->response.count);
		ret = -EPROTO;
		goto unregister;
	}

	for (unsigned int i = 0; i < 4; i++) {
		u64 expected = request.values[i] ^ FFA_REF_INDIRECT_XOR_MASK;

		if (ctx->response.values[i] != expected) {
			dev_err(&ffa_dev->dev,
					"Indirect payload mismatch at index %u: "
					"got 0x%016llx expected 0x%016llx\n",
					i,
					(unsigned long long)ctx->response.values[i],
					(unsigned long long)expected);
			ret = -EPROTO;
			goto unregister;
		}
	}

	dev_info(&ffa_dev->dev, "Indirect Request/Response fully validated\n");

	ret = 0;

unregister:
	notifier_ops->fwk_notify_relinquish(ffa_dev, 0);
	//notifier_ops->sched_recv_cb_unregister(ffa_dev);

	ctx->registered = false;

	return ret;
}

static void ffa_ref_indirect_ctx_cleanup(struct ffa_client_ctx *ctx)
{
	struct ffa_ref_indirect_ctx *ind_ctx = &ctx->ind_ctx;

	ind_ctx->registered = false;
	ind_ctx->received = false;

	memset(&ind_ctx->response, 0, sizeof(ind_ctx->response));
}

void ffa_indirect_msg_remove(struct ffa_device *ffa_dev)
{
	struct ffa_client_ctx *client_ctx = ffa_dev_get_drvdata(ffa_dev);
	struct ffa_ref_indirect_ctx *ctx = &client_ctx->ind_ctx;

	if (ctx) {
		if (ctx->registered &&
			ffa_dev->ops &&
			ffa_dev->ops->notifier_ops &&
			ffa_dev->ops->notifier_ops->fwk_notify_relinquish) {
			
			ffa_dev->ops->notifier_ops->fwk_notify_relinquish(ffa_dev, 0);
		}

		ffa_ref_indirect_ctx_cleanup(client_ctx);
	}
}
