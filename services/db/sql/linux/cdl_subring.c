// SPDX-License-Identifier: GPL-2.0-or-later
#include <linux/atomic.h>
#include <linux/fs.h>
#include <linux/idr.h>
#include <linux/io.h>
#include <linux/io_uring/cmd.h>
#include <linux/kref.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/slab.h>

#define CDL_BIND 1
#define CDL_NOTIFY 2
#define CDL_SIGNAL_BIND 3
#define CDL_BELL_OFFSET 64

extern int sigbpf_step(unsigned int member, const u64 arguments[5], u64 *output);

struct cdl_device {
	struct pci_dev *pci;
	struct miscdevice misc;
	struct kref refs;
	struct mutex lock;
	struct inode *inode;
	void *memory;
	resource_size_t address;
	resource_size_t length;
	char name[32];
	int id;
	bool removed;
};

struct cdl_file {
	struct cdl_device *device;
	struct mutex lock;
	u64 offset;
	u64 length;
	bool bound;
	atomic64_t *signal;
	int (*signal_step)(unsigned int member, const u64 arguments[5], u64 *output);
};

struct cdl_range { __le64 offset; __le64 length; };
static DEFINE_IDA(cdl_ids);

static void cdl_destroy(struct kref *refs)
{
	struct cdl_device *device = container_of(refs, struct cdl_device, refs);
	if (device->inode)
		iput(device->inode);
	memunmap(device->memory);
	pci_release_region(device->pci, 2);
	pci_disable_device(device->pci);
	pci_dev_put(device->pci);
	ida_free(&cdl_ids, device->id);
	kfree(device);
}

static int cdl_open(struct inode *inode, struct file *file)
{
	struct miscdevice *misc = file->private_data;
	struct cdl_device *device = container_of(misc, struct cdl_device, misc);
	struct cdl_file *session = kzalloc(sizeof(*session), GFP_KERNEL);
	if (!session)
		return -ENOMEM;
	mutex_lock(&device->lock);
	if (device->removed) {
		mutex_unlock(&device->lock);
		kfree(session);
		return -ENODEV;
	}
	if (!device->inode)
		device->inode = igrab(inode);
	kref_get(&device->refs);
	mutex_unlock(&device->lock);
	session->device = device;
	mutex_init(&session->lock);
	file->private_data = session;
	return 0;
}

static int cdl_release(struct inode *inode, struct file *file)
{
	struct cdl_file *session = file->private_data;
	if (session->signal_step)
		symbol_put(sigbpf_step);
	kref_put(&session->device->refs, cdl_destroy);
	kfree(session);
	return 0;
}

static int cdl_command(struct io_uring_cmd *command, unsigned int issue_flags)
{
	struct cdl_file *session = command->file->private_data;
	struct cdl_device *device = session->device;
	struct cdl_range range;
	u64 offset, length;
	int result = 0;

	memcpy(&range, io_uring_sqe_cmd(command->sqe, struct cdl_range), sizeof(range));
	offset = le64_to_cpu(range.offset);
	length = le64_to_cpu(range.length);
	if (!mutex_trylock(&session->lock))
		return -EAGAIN;
	if (!mutex_trylock(&device->lock)) {
		mutex_unlock(&session->lock);
		return -EAGAIN;
	}
	if (device->removed) {
		result = -ENODEV;
		goto out;
	}
	switch (command->cmd_op) {
	case CDL_BIND:
		if (!length || !IS_ALIGNED(offset, PAGE_SIZE) || !IS_ALIGNED(length, PAGE_SIZE) ||
		    offset > device->length || length > device->length - offset) {
			result = -EINVAL;
			break;
		}
		if (session->bound && (session->offset != offset || session->length != length)) {
			result = -EBUSY;
			break;
		}
		session->offset = offset;
		session->length = length;
		session->bound = true;
		break;
	case CDL_NOTIFY:
		if (!session->bound || offset || length) {
			result = -EINVAL;
			break;
		}
		if (session->signal) {
			atomic64_t *signal = session->signal;
			u64 state = atomic64_read_acquire(&signal[1]);
			u64 acknowledged = atomic64_read_acquire(&signal[2]);
			u64 offered = atomic64_read_acquire(&signal[3]);
			u64 arguments[5] = { state, acknowledged >= (state >> 1),
				offered ? (offered << 1) | 1 : 0, session->offset, device->id };
			u64 output;
			if (offered > (U64_MAX >> 1)) { result = -EOVERFLOW; break; }
			result = session->signal_step(0, arguments, &output);
			if (result) break;
			atomic64_inc(&signal[4]);
			if ((state & 1) && !arguments[1]) atomic64_inc(&signal[5]);
			atomic64_set_release(&signal[1], output);
			if (state == output) break;
			atomic64_inc(&signal[6]);
		}
		atomic64_inc_return((atomic64_t *)(device->memory + session->offset + CDL_BELL_OFFSET));
		break;
	case CDL_SIGNAL_BIND:
		if (!session->bound || length != 8 * sizeof(u64) || !IS_ALIGNED(offset, sizeof(u64)) ||
		    offset > session->length || length > session->length - offset || session->signal) {
			result = -EINVAL;
			break;
		}
		session->signal_step = symbol_get(sigbpf_step);
		if (!session->signal_step) { result = -ENODEV; break; }
		session->signal = device->memory + session->offset + offset;
		break;
	default:
		result = -EOPNOTSUPP;
	}
out:
	mutex_unlock(&device->lock);
	mutex_unlock(&session->lock);
	return result;
}

static int cdl_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct cdl_file *session = file->private_data;
	struct cdl_device *device = session->device;
	u64 offset = (u64)vma->vm_pgoff << PAGE_SHIFT;
	u64 length = vma->vm_end - vma->vm_start;
	int result;
	mutex_lock(&session->lock);
	mutex_lock(&device->lock);
	if (device->removed) {
		result = -ENODEV;
		goto out;
	}
	if (vma->vm_pgoff > (U64_MAX >> PAGE_SHIFT) ||
	    !session->bound || offset > session->length || length > session->length - offset ||
	    !(vma->vm_flags & VM_SHARED) || (vma->vm_flags & VM_EXEC)) {
		result = -EINVAL;
		goto out;
	}
	/* This device exposes QEMU RAM. Kernel and user mappings both use WB. */
	vm_flags_clear(vma, VM_MAYEXEC);
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP | VM_IO);
	result = remap_pfn_range(vma, vma->vm_start,
		(device->address + session->offset + offset) >> PAGE_SHIFT,
		length, vma->vm_page_prot);
out:
	mutex_unlock(&device->lock);
	mutex_unlock(&session->lock);
	return result;
}

static const struct file_operations cdl_operations = {
	.owner = THIS_MODULE,
	.open = cdl_open,
	.release = cdl_release,
	.mmap = cdl_mmap,
	.uring_cmd = cdl_command,
};

static int cdl_probe(struct pci_dev *pci, const struct pci_device_id *id)
{
	struct cdl_device *device;
	int result;
	if (!(pci_resource_flags(pci, 2) & IORESOURCE_MEM) || pci_resource_len(pci, 2) < PAGE_SIZE)
		return -ENODEV;
	result = pci_enable_device_mem(pci);
	if (result)
		return result;
	result = pci_request_region(pci, 2, "cdl-subring");
	if (result)
		goto disable;
	device = kzalloc(sizeof(*device), GFP_KERNEL);
	if (!device) { result = -ENOMEM; goto release; }
	device->memory = memremap(pci_resource_start(pci, 2), pci_resource_len(pci, 2), MEMREMAP_WB);
	if (!device->memory) { result = -ENOMEM; goto free; }
	device->id = ida_alloc(&cdl_ids, GFP_KERNEL);
	if (device->id < 0) { result = device->id; goto unmap; }
	device->pci = pci_dev_get(pci);
	device->address = pci_resource_start(pci, 2);
	device->length = pci_resource_len(pci, 2);
	kref_init(&device->refs);
	mutex_init(&device->lock);
	snprintf(device->name, sizeof(device->name), "cdl-subring%d", device->id);
	device->misc = (struct miscdevice) { .minor = MISC_DYNAMIC_MINOR, .name = device->name,
		.fops = &cdl_operations, .parent = &pci->dev, .mode = 0600 };
	result = misc_register(&device->misc);
	if (result) { kref_put(&device->refs, cdl_destroy); return result; }
	pci_set_drvdata(pci, device);
	return 0;
unmap:
	memunmap(device->memory);
free:
	kfree(device);
release:
	pci_release_region(pci, 2);
disable:
	pci_disable_device(pci);
	return result;
}

static void cdl_remove(struct pci_dev *pci)
{
	struct cdl_device *device = pci_get_drvdata(pci);
	mutex_lock(&device->lock);
	device->removed = true;
	if (device->inode)
		unmap_mapping_range(device->inode->i_mapping, 0, 0, 1);
	mutex_unlock(&device->lock);
	misc_deregister(&device->misc);
	kref_put(&device->refs, cdl_destroy);
}

static const struct pci_device_id cdl_devices[] = { { PCI_DEVICE(0x1af4, 0x1110) }, { } };
MODULE_DEVICE_TABLE(pci, cdl_devices);
static struct pci_driver cdl_driver = { .name = "cdl-subring", .id_table = cdl_devices,
	.probe = cdl_probe, .remove = cdl_remove };
module_pci_driver(cdl_driver);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Bounded io_uring command access to RAM-backed PCI arenas");
