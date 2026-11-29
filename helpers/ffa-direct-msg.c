#include "ffa_client_internal.h"

/* matching the small test protocol implemented by the Secure Partition.
 * NOTE: this is a small application-level request/response protocol
 * on top of the FF-A Direct messaging for testing the 
 * Linux <-> SP Direct Messaging round-trip Test */
#define FFA_REF_REQUEST_MAGIC       0x4c4e5831  /* LNX1 */
#define FFA_REF_RESPONSE_MAGIC      0x53505231  /* SPR1 */

#define FFA_REF_OPCODE_XOR          1

#define FFA_REF_REQUEST_NONCE       0x1234abcd
#define FFA_REF_REQUEST_VALUE       0x11223344

#define FFA_REF_XOR_MASK            0xa5a5a5a5
#define FFA_REF_RESPONSE_TRAILER    0x53504f4e  /* SPON */

#define FFA_REF_STATUS_OK           0

/* Application-level message payload protocol for Direct messaging v2 */
#define FFA_REF2_REQUEST_MAGIC		0x4c4e5832ULL
#define FFA_REF2_OPCODE_XOR		0x1ULL
#define FFA_REF2_RESPONSE_MAGIC		0x53505232ULL
#define FFA_REF2_XOR_MASK		0xa5a5a5a5a5a5a5a5ULL
#define FFA_REF2_STATUS_OK		0x0ULL
#define FFA_REF2_SEQUENCE_NO		0x1ULL


int ffa_direct_msg_test(struct ffa_device *ffa_dev)
{
	const struct ffa_msg_ops *msg_ops;
	struct ffa_send_direct_data msg = {0};
	int ret;

	if (!ffa_dev->ops || !ffa_dev->ops->msg_ops) {
		dev_err(&ffa_dev->dev,
				"FF-A messaging operations unavailable\n");
		return -EOPNOTSUPP;
	}

	msg_ops = ffa_dev->ops->msg_ops;

	if (!msg_ops->mode_32bit_set || !msg_ops->sync_send_receive) {
		dev_err(&ffa_dev->dev,
				"Required FF-A messaging operations unavailable\n");
		return -EOPNOTSUPP;
	}

	// make linux's native FF-A core choose 32 bit messaging convention
	msg_ops->mode_32bit_set(ffa_dev);
	
	dev_info(&ffa_dev->dev, "Using FF-A 32 bit Direct Messaging\n");

	// prepare the request payload
	msg.data0 = FFA_REF_REQUEST_MAGIC;
	msg.data1 = FFA_REF_OPCODE_XOR;
	msg.data2 = FFA_REF_REQUEST_NONCE;
	msg.data3 = FFA_REF_REQUEST_VALUE;
	msg.data4 = 0;

	dev_info(&ffa_dev->dev, "Sending Direct Request to SP\n");


	// the call for Linux<->SP communication, implemented by linux's native
	// FF-A core as sync_send_receive
	ret = msg_ops->sync_send_receive(ffa_dev, &msg);

	if (ret) {
		dev_err(&ffa_dev->dev,
				"FF-A Direct Messaging Failed: %d\n", ret);
		return ret;
	}

	dev_info(&ffa_dev->dev, "Received Direct response from SP\n");

	// validate the Direct response from SP
	if ((u32)msg.data0 != FFA_REF_RESPONSE_MAGIC) {
		dev_err(&ffa_dev->dev,
				"Incorrect response magic: 0x%08x\n",
				(u32)msg.data0);
		return -EPROTO;
	}

	if ((u32)msg.data1 != FFA_REF_STATUS_OK) {
		dev_err(&ffa_dev->dev,
				"SP returned protocol error status: %u\n",
				(u32)msg.data1);
		return -EPROTO;
	}

	if ((u32)msg.data2 != FFA_REF_REQUEST_NONCE) {
		dev_err(&ffa_dev->dev,
				"Nonce mismatch: 0x%08x\n",
				(u32)msg.data2);
		return -EPROTO;
	}

	if ((u32)msg.data3 !=(FFA_REF_REQUEST_VALUE ^ FFA_REF_XOR_MASK)) {
		dev_err(&ffa_dev->dev,
				"Incorrect transformed value: 0x%08x expected: 0x%08x\n",
				(u32)msg.data3,
				(FFA_REF_REQUEST_VALUE ^ FFA_REF_XOR_MASK));
		return -EPROTO;
	}

	if ((u32)msg.data4 != FFA_REF_RESPONSE_TRAILER) {
		dev_err(&ffa_dev->dev,
				"Incorrect Response Trailer: 0x%08x\n",
				(u32)msg.data4);
		return -EPROTO;
	}

	dev_info(&ffa_dev->dev, "All response fields validated\n");

	dev_info(&ffa_dev->dev,
			"Response: magic=0x%08x status=%u nonce=0x%08x value=0x%08x trailer=0x%08x\n",
			(u32)msg.data0,
             		(u32)msg.data1,
             		(u32)msg.data2,
             		(u32)msg.data3,
             		(u32)msg.data4);

	return 0;
}


int ffa_direct_msg2_test(struct ffa_device *ffa_dev)
{
	unsigned long request_pattern[14] = {
		FFA_REF2_REQUEST_MAGIC,    /* x4: Magic */
		FFA_REF2_OPCODE_XOR,	   /* x5: Command */
		FFA_REF2_SEQUENCE_NO,      /* x6: Sequence number */
		0x0123456789abcdefULL,     /* x7 */
		0xfedcba9876543210ULL,     /* x8 */
		0x8000000000000000ULL,     /* x9 */
		0x7fffffffffffffffULL,     /* x10 */
		0xffffffffffffffffULL,     /* x11 */
		0x0000000100000000ULL,     /* x12 */
		0xdeadbeefcafebabeULL,     /* x13 */
		0x0102030405060708ULL,     /* x14 */
		0x8877665544332211ULL,     /* x15 */
		0xaaaaaaaa55555555ULL,     /* x16 */
		0x00000000ffffffffULL,     /* x17 */
	};

	const struct ffa_msg_ops *msg_ops;
	struct ffa_send_direct_data2 msg = {0};
	int ret;
	
	msg_ops = ffa_dev->ops->msg_ops;

	if (!msg_ops|| !msg_ops->sync_send_receive2) {
		dev_err(&ffa_dev->dev,
				"Required FF-A messaging operations unavailable\n");
		return -EOPNOTSUPP;
	}

	for (unsigned int i = 0; i < 14; i++) {
		msg.data[i] = request_pattern[i];
	}

	dev_info(&ffa_dev->dev, "Sending Direct Request to SP\n");
	ret = msg_ops->sync_send_receive2(ffa_dev, &msg);
	if (ret) {
		dev_err(&ffa_dev->dev,
				"FF-A Direct Messaging v2 Failed: %d\n", ret);
		return ret;
	}	

	dev_info(&ffa_dev->dev, "Received Direct response from SP\n");

	if (msg.data[0] != FFA_REF2_RESPONSE_MAGIC)
		return -EPROTO;
	if (msg.data[1] != FFA_REF2_STATUS_OK)
		return -EPROTO;
	if (msg.data[2] != FFA_REF2_SEQUENCE_NO)
		return -EPROTO;

	for (unsigned int i = 3; i < 14; i++) {
		u64 expected = (u64)request_pattern[i] ^ FFA_REF2_XOR_MASK;

		if ((u64)msg.data[i] != expected) {
			dev_err(&ffa_dev->dev,
				"Payload mismatch: x%u: expected 0x%16llx got 0x%16llx\n",
				i + 4,
				(unsigned long long)expected,
				(unsigned long long)msg.data[i]);
			return -EPROTO;
		}
	}

	dev_info(&ffa_dev->dev, "All response fields validated\n");
	
	return 0;
}
