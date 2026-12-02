#include "ffa_client_internal.h"

#define FFA_MEM_SHARE_PAGE_SIZE		4096

// direct msg protocol commands to tell SP via direct msg that the memory handle has been created
#define FFA_SP_CMD_MAP_SHARED_MEM		0x11
#define FFA_SP_CMD_UNMAP_SHARED_MEM		0x12

#define SP_STATUS_SHARING_ACK			8
#define SP_STATUS_MEM_OP_FAILED			9

struct test_payload {
	u32 magic;
	u32 version;

	u32 values[4];
};

void populate_page_with_test_payload(void *page)
{
	struct test_payload *payload;
	payload = (struct test_payload *)page;

	payload->magic = 0x33333333;
	payload->version = 0x1;
	
	for (int i = 0; i < 4; i++) {
		payload->values[i] = i + 20;
	}
}

void print_payload(void *page, struct ffa_device *ffa_dev)
{
	struct test_payload *payload = page;

	dev_info(&ffa_dev->dev, "Magic: %u Version: %u \nValues:  ", payload->magic, payload->version);
	for (int i = 0; i < 4; i++) {
		dev_info(&ffa_dev->dev, "%u	", payload->values[i]);
	}
	dev_info(&ffa_dev->dev, "\n");
}

int prepare_memory_share(struct ffa_device *ffa_dev, struct ffa_mem_ops_args *share_args,
		struct scatterlist *sgl, struct ffa_mem_region_attributes *mem_attr)
{
	dev_info(&ffa_dev->dev,"prepare_memory_share() called\n");

	struct ffa_client_ctx *client_ctx;
	struct ffa_ref_sp_mem_ctx *ctx;
	int ret;
	
	client_ctx = ffa_dev_get_drvdata(ffa_dev);
	ctx = &client_ctx->mem_ctx;

	// wrapping the page in a scatterlist, as ffa-driver wants just that
	sg_init_table(sgl, 1);
	sg_set_page(sgl, ctx->shared_page, PAGE_SIZE, 0);

	*mem_attr = (struct ffa_mem_region_attributes) {
		.receiver = ffa_dev->vm_id,
		.attrs = FFA_MEM_RW,
	};

	*share_args = (struct ffa_mem_ops_args) {
		.use_txbuf = true,
		.nattrs = 1,
		.flags = 0,
		.tag = 0,
		.sg = sgl,
		.attrs = mem_attr,
	};
	
	return 0;
}

int do_memory_share(struct ffa_device *ffa_dev)
{
	struct ffa_mem_ops_args share_args = {};
	struct ffa_mem_region_attributes mem_attr;
	struct scatterlist sgl;
	const struct ffa_mem_ops *mem_ops = ffa_dev->ops->mem_ops;
	struct ffa_client_ctx *client_ctx;
	struct ffa_ref_sp_mem_ctx *ctx;
	int ret;

	client_ctx = ffa_dev_get_drvdata(ffa_dev);
	ctx = &client_ctx->mem_ctx;

	if (!mem_ops)
		return -EOPNOTSUPP;

	ret = prepare_memory_share(ffa_dev, &share_args, &sgl, &mem_attr);
	if (ret)
		return ret;
	
	// TODO: does memory_share() consume the scatterlist and attributes 
	// synchronously, or does it retain their pointers?
	// if it retains them or uses async, shift this whole struct to client_ctx,
	// as we need long-lived storage
	ret = mem_ops->memory_share(&share_args);
	if (ret) {
		dev_err(&ffa_dev->dev, "FFA_MEM_SHARE failed\n");
		return ret;
	}

	ctx->g_handle = share_args.g_handle;
	ctx->tag = share_args.tag;
	dev_info(&ffa_dev->dev, "Shared page with SP 0x%x, Handle: 0x%llx tag: 0x%llx\n",
			ffa_dev->vm_id, share_args.g_handle, share_args.tag);
	return 0;
}


int inform_sp(struct ffa_device *ffa_dev, uint64_t handle, uint64_t tag)
{
	dev_dbg(&ffa_dev->dev, "inform_sp() called\n");

	const struct ffa_msg_ops *msg_ops = ffa_dev->ops->msg_ops;

	struct ffa_send_direct_data2 msg = {0};
	int ret;
	
	msg.data[0] = FFA_REF2_REQUEST_MAGIC;
	msg.data[1] = FFA_SP_CMD_MAP_SHARED_MEM;
	msg.data[2] = handle;
	msg.data[3] = tag;

	// using 64bit direct msg interface for a single register can send the global handle 
	// or can use 32 bit but split the handle into two 32 bit values
	ret = msg_ops->sync_send_receive2(ffa_dev, &msg);
	if (ret) {
		return ret;
	}

	if (msg.data[1] != SP_STATUS_SHARING_ACK) {
		dev_err(&ffa_dev->dev, "SP did not acknowledge memory receival (status code: %ld)\n", msg.data[1]);
		return -EPROTO;
	}

	dev_info(&ffa_dev->dev, "[SP Ack] informed Memory retrieval completed\n");
	
	return 0;
}

int scratchpad(void **page, struct ffa_device *ffa_dev)
{
	struct ffa_client_ctx *client_ctx;
	struct ffa_ref_sp_mem_ctx *ctx;
	void *vaddr;
	phys_addr_t phys;
	int ret;

	client_ctx = ffa_dev_get_drvdata(ffa_dev);
	ctx = &client_ctx->mem_ctx;

	ctx->shared_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!ctx->shared_page)
		return -ENOMEM;
	
	/* Get kernel virtual address */
	vaddr = page_address(ctx->shared_page);
	/* Get physical address */
	phys = page_to_phys(ctx->shared_page);

	dev_info(&ffa_dev->dev, "Virtual address: %p\n", ctx->shared_page);
	dev_info(&ffa_dev->dev, "Physical address: %pa\n", &phys);
	
	// TODO: no need to check, as alloc_page is guaranteed to be 4K page-aligned, REMOVE THIS
	if (!IS_ALIGNED((unsigned long)vaddr, FFA_MEM_SHARE_PAGE_SIZE)) {
		dev_err(&ffa_dev->dev, "Page is not 4KiB aligned as per FF-A\n");
		goto err_free;
	}

	*page = vaddr;

	populate_page_with_test_payload(*page);

	ret = do_memory_share(ffa_dev);
	if (ret) {
		dev_err(&ffa_dev->dev, "memory sharing with SP failed: %d\n", ret);
		goto err_free;
	}

	ret = inform_sp(ffa_dev, ctx->g_handle, ctx->tag);
	if (ret) {
		dev_err(&ffa_dev->dev, "FF-A Direct Messaging v2 Failed: %d\n", ret);
		goto err_reclaim;
	}
	dev_info(&ffa_dev->dev, "SP has been informed with the shared page handle and SP acknowledged\n");

	return 0;

err_reclaim:
	ffa_dev->ops->mem_ops->memory_reclaim(ctx->g_handle, 0);

err_free:
	__free_page(ctx->shared_page);
	ctx->shared_page = NULL;
	return -EINVAL;;
}
