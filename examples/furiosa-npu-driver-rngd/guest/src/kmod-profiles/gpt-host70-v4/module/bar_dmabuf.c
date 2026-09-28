// SPDX-License-Identifier: GPL-2.0
// BAR4 HBM export. The UAPI is the installed RNGD BAR interface.
#include <linux/dma-buf.h>
#include <linux/dma-mapping.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/mm.h>
#include <linux/pci.h>
#include <linux/scatterlist.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

struct furiosa_bar_region {
	u64 offset;
	u64 size;
	s32 fd;
} __packed;

struct furiosa_bar_buffer {
	struct pci_dev *function;
	resource_size_t physical;
	u64 size;
};

static struct sg_table *furiosa_bar_map(struct dma_buf_attachment *attachment,
				       enum dma_data_direction direction)
{
	struct furiosa_bar_buffer *private = attachment->dmabuf->priv;
	struct sg_table *table;
	dma_addr_t dma;
	int result;

	dma = dma_map_resource(attachment->dev, private->physical, private->size,
			       direction, DMA_ATTR_FORCE_CONTIGUOUS);
	if (dma_mapping_error(attachment->dev, dma))
		return ERR_PTR(-EIO);
	table = kzalloc(sizeof(*table), GFP_KERNEL);
	if (!table) {
		result = -ENOMEM;
		goto unmap;
	}
	result = sg_alloc_table(table, 1, GFP_KERNEL);
	if (result)
		goto free_table;
	sg_set_page(table->sgl, NULL, private->size, 0);
	sg_dma_address(table->sgl) = dma;
	sg_dma_len(table->sgl) = private->size;
	return table;

free_table:
	kfree(table);
unmap:
	dma_unmap_resource(attachment->dev, dma, private->size, direction,
			   DMA_ATTR_FORCE_CONTIGUOUS);
	return ERR_PTR(result);
}

static void furiosa_bar_unmap(struct dma_buf_attachment *attachment,
			      struct sg_table *table,
			      enum dma_data_direction direction)
{
	struct furiosa_bar_buffer *private = attachment->dmabuf->priv;
	dma_unmap_resource(attachment->dev, sg_dma_address(table->sgl),
			   private->size, direction, DMA_ATTR_FORCE_CONTIGUOUS);
	sg_free_table(table);
	kfree(table);
}

static int furiosa_bar_mmap(struct dma_buf *buffer, struct vm_area_struct *vma)
{
	struct furiosa_bar_buffer *private = buffer->priv;
	u64 offset;
	unsigned long length = vma->vm_end - vma->vm_start;

	if (vma->vm_pgoff > private->size >> PAGE_SHIFT)
		return -EINVAL;
	offset = (u64)vma->vm_pgoff << PAGE_SHIFT;
	if (length > private->size - offset)
		return -EINVAL;
	vma->vm_page_prot = pgprot_noncached(vma->vm_page_prot);
	vm_flags_set(vma, VM_IO | VM_DONTEXPAND | VM_DONTDUMP);
	return io_remap_pfn_range(vma, vma->vm_start,
				  (private->physical + offset) >> PAGE_SHIFT,
				  length, vma->vm_page_prot);
}

static void furiosa_bar_release(struct dma_buf *buffer)
{
	struct furiosa_bar_buffer *private = buffer->priv;
	pci_dev_put(private->function);
	kfree(private);
}

static const struct dma_buf_ops furiosa_bar_ops = {
	.map_dma_buf = furiosa_bar_map,
	.unmap_dma_buf = furiosa_bar_unmap,
	.mmap = furiosa_bar_mmap,
	.release = furiosa_bar_release,
};

long furiosa_bar_export_dmabuf(struct pci_dev *function, int bar,
			       unsigned long argument)
{
	struct furiosa_bar_region region;
	struct furiosa_bar_buffer *private;
	struct dma_buf *buffer;
	DEFINE_DMA_BUF_EXPORT_INFO(export);
	resource_size_t extent;
	int fd;

	if (!function || bar != 4)
		return -EINVAL;
	if (copy_from_user(&region, (void __user *)argument, sizeof(region)))
		return -EFAULT;
	extent = pci_resource_len(function, bar);
	if (!region.size || region.size > U32_MAX ||
	    !IS_ALIGNED(region.offset, PAGE_SIZE) ||
	    !IS_ALIGNED(region.size, PAGE_SIZE) ||
	    region.offset < SZ_256M || region.size > extent ||
	    region.offset > extent - region.size)
		return -EINVAL;
	private = kzalloc(sizeof(*private), GFP_KERNEL);
	if (!private)
		return -ENOMEM;
	private->function = pci_dev_get(function);
	private->physical = pci_resource_start(function, bar) + region.offset;
	private->size = region.size;
	export.ops = &furiosa_bar_ops;
	export.size = region.size;
	export.flags = O_RDWR | O_CLOEXEC;
	export.priv = private;
	buffer = dma_buf_export(&export);
	if (IS_ERR(buffer)) {
		long result = PTR_ERR(buffer);
		pci_dev_put(private->function);
		kfree(private);
		return result;
	}
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		dma_buf_put(buffer);
		return fd;
	}
	region.fd = fd;
	if (copy_to_user((void __user *)argument, &region, sizeof(region))) {
		put_unused_fd(fd);
		dma_buf_put(buffer);
		return -EFAULT;
	}
	fd_install(fd, buffer->file);
	return 0;
}
