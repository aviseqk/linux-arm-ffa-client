#include "include/ffa_client_internal.h"

/* UUID for ref-test-SP */
static const struct ffa_device_id ffa_ref_client_id_table[] = {
	{
		.uuid = UUID_INIT(
				0xf250793f,
				0xe540,
				0x097a,
				0xb9, 0x68, 0x83, 0xbd,
				0x7d, 0xa0, 0xbb, 0x4c
				),
	},
	{}
};

/* callback for linux scheduler to invoke when it learns SP needs scheduling via SRI */
void ffa_ref_sched_recv_cb(u16 vcpu, bool is_per_vcpu, void *cb_data)
{
	struct ffa_device *ffa_dev = cb_data;

	dev_info(&ffa_dev->dev,
		"Schedule receiver callback: vcpu=%u per_vcpu=%d\n", vcpu, is_per_vcpu);

	// NOTE: because in callback registeration, we have ffa_dev as cb_data, maybe we can think 
	// of adding ffa_dev in ctx so that that could be passed on to the callbacks
	//struct ffa_ref_indirect_ctx *ctx = cb_data;
	
	int ret = ffa_dev->ops->cpu_ops->run(ffa_dev, vcpu);

	dev_info(&ffa_dev->dev,"FFA_RUN completed: ret=%d\n", ret);
}

static int ffa_ref_client_probe(struct ffa_device *ffa_dev)
{
	struct ffa_client_ctx* ctx;
	const struct ffa_notifier_ops *notifier_ops;
	int ret;

	ctx = devm_kzalloc(&ffa_dev->dev, sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	ffa_dev_set_drvdata(ffa_dev, ctx);

	dev_info(&ffa_dev->dev, "FF-A reference client probed\n");
	dev_info(&ffa_dev->dev,
			"Discovered our SP, endpoint ID=0x%04x\n", (u16)ffa_dev->vm_id);

	
	// check that the SP supports direct requests reception
	if (!ffa_partition_supports_direct_recv(ffa_dev)) {
		dev_err(&ffa_dev->dev, "Partition does not advertise Direct Request Reception\n");
		return -EOPNOTSUPP;
	}
	
	dev_info(&ffa_dev->dev, "[TEST1: Direct Messaging]\n");
	ret = ffa_direct_msg_test(ffa_dev); 
	if (ret != 0) {
		dev_err(&ffa_dev->dev, "Linux <-> SP direct messaging test FAILED\n");
		return -1;
	}
	
	dev_info(&ffa_dev->dev, "Linux <-> SP direct messaging test PASSED\n");

	// reset the `mode_32bit` mode and then check that SP supports direct requests v2
	// TODO: do not do this manually, tampering with kernel's internal values,
	// rather do the v2 test first and then set mode32_bit via the exposed interface
	ffa_dev->mode_32bit = false;
	if (!ffa_partition_supports_direct_req2_recv(ffa_dev)) {
		dev_err(&ffa_dev->dev, "Partition does not advertise Direct Request v2 Reception\n");
		return -EOPNOTSUPP;
	}

	dev_info(&ffa_dev->dev, "[TEST2: Direct Messaging v2]\n");
	ret = ffa_direct_msg2_test(ffa_dev); 
	if (ret != 0) {
		dev_err(&ffa_dev->dev, "Linux <-> SP direct messaging v2 test FAILED\n");
		return -1;
	}
	
	dev_info(&ffa_dev->dev, "Linux <-> SP direct messaging v2 test PASSED\n");
	
	if (!ffa_partition_supports_indirect_msg(ffa_dev)) {
		dev_err(&ffa_dev->dev, "Partition does not advertise Indirect Messaging\n");
		return -EOPNOTSUPP;
	}

	/* INFO: need to register the SRI i.e. the scheduler callback before the notification test */
	notifier_ops = ffa_dev->ops->notifier_ops;

	if (!notifier_ops->sched_recv_cb_register || 
		!notifier_ops->sched_recv_cb_unregister ||
		!ffa_dev->ops->cpu_ops ||
		!ffa_dev->ops->cpu_ops->run) {

		dev_err(&ffa_dev->dev, "Required scheduler operations unavailable\n");
		return -EOPNOTSUPP;
	}

	ret = notifier_ops->sched_recv_cb_register(ffa_dev, ffa_ref_sched_recv_cb, ffa_dev);
	if (ret) {
		dev_err(&ffa_dev->dev, "Failed to register scheduler reciever callback: %d\n", ret);
		return ret;
	}
	dev_info(&ffa_dev->dev, "Scheduler Receiver Callback registered for notification tests\n");

	// BUG: notification test from here REMOVE THIS FROM HERE, MAYBE?
	dev_info(&ffa_dev->dev, "[TEST]: FF-A Notification Lifecycle Test\n");
	ret = ffa_ref_notification_complete_test(ffa_dev);
	
	/* unregister Scheduler reciever callbacks whether notification test passed or failed,
	 * as for later indirect msg test, it is re-registered again */
	{
		int unreg_ret;

		unreg_ret = notifier_ops->sched_recv_cb_unregister(ffa_dev);
		if (unreg_ret) {
			dev_err(&ffa_dev->dev, "Failed to unregister the SRI callbacks: %d\n", ret);
			
			if (!ret)
				ret = unreg_ret;
		}
	}

	if (ret) {
		dev_err(&ffa_dev->dev, "FF-A Notification Lifecycle tests FAILED: %d\n",ret);
		return ret;
	} else {
		dev_info(&ffa_dev->dev,"[TEST]: FF-A Notification Lifecycle tests PASSED\n");
	}
	
	dev_info(&ffa_dev->dev, "[TEST3]: Indirect Messaging\n");
	ret = ffa_indirect_msg_test(ffa_dev);
	if (ret == -ETIMEDOUT) {
		dev_err(&ffa_dev->dev,
				"Indirect messaging timed out; "
				"callback remains registered for cleanup\n");
	} else if (ret) {
		dev_err(&ffa_dev->dev, "Linux <-> SP indirect messaging test FAILED\n");
		return ret;
	} else {
		dev_info(&ffa_dev->dev, "Linux <-> SP indirect messaging test PASSED\n");
	}

	// TODO: scratchpad is a temp name, rename it later
	void *page;
	ret = scratchpad(&page, ffa_dev);
	if (ret){
		dev_info(&ffa_dev->dev, "scratchpad failed with %d\n", ret);
		return ret;
	}

	print_payload(page, ffa_dev);

	return 0;
}

static void ffa_ref_client_remove(struct ffa_device *ffa_dev)
{

	ffa_indirect_msg_remove(ffa_dev);

	// TODO: add a flag like registered in ctx for the sched recv callback being registered too
	if (ffa_dev->ops && ffa_dev->ops->notifier_ops &&
			ffa_dev->ops->notifier_ops->sched_recv_cb_unregister) {
		ffa_dev->ops->notifier_ops->sched_recv_cb_unregister(ffa_dev);
	}

	ffa_memory_cleanup(ffa_dev);

	dev_info(&ffa_dev->dev, "FF-A reference client removed\n");
}

// TODO: Linux Arm FFA Driver gives a notifier_ops registration, handle in this struct, use that instead of individual callback registrations
static struct ffa_driver ffa_ref_client_driver = {
	.name = "ffa_ref_client",
	.probe = ffa_ref_client_probe,
	.remove = ffa_ref_client_remove,
	.id_table = ffa_ref_client_id_table,
};

module_ffa_driver(ffa_ref_client_driver)

MODULE_AUTHOR("Abhishek Kumar");
MODULE_DESCRIPTION("Linux Client Driver for our ref FFA SP");
MODULE_LICENSE("GPL v2");
