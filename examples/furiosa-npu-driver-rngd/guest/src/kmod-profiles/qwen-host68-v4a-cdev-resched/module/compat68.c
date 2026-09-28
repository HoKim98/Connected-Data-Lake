// SPDX-License-Identifier: GPL-2.0
// Linux 6.8 C ABI for APIs omitted by generated Rust bindings.
#include <linux/cdev.h>
#include <linux/dma-buf.h>
#include <linux/dma-mapping.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/rcupdate.h>
#include <linux/uaccess.h>

/* The Rust binding for cdev is opaque; node.rs reserves this storage. */
_Static_assert(sizeof(struct cdev) <= sizeof(unsigned long) * 32,
	       "Rust cdev storage is too small");
_Static_assert(_Alignof(struct cdev) <= _Alignof(unsigned long),
	       "Rust cdev storage alignment is insufficient");

unsigned long rngd68_copy_from_user(void *dst, const void __user *src, unsigned long n) { return copy_from_user(dst, src, n); }
unsigned long rngd68_copy_to_user(void __user *dst, const void *src, unsigned long n) { return copy_to_user(dst, src, n); }
u32 rngd68_readl(const void __iomem *addr) { return readl(addr); }
void rngd68_writel(u32 value, void __iomem *addr) { writel(value, addr); }
int rngd68_pci_enable_device_mem(struct pci_dev *pdev) { return pci_enable_device_mem(pdev); }
void rngd68_pci_set_master(struct pci_dev *pdev) { pci_set_master(pdev); }
void rngd68_pci_clear_master(struct pci_dev *pdev) { pci_clear_master(pdev); }
void rngd68_pci_disable_device(struct pci_dev *pdev) { pci_disable_device(pdev); }
int rngd68_dma_set_mask_and_coherent(struct device *dev, u64 mask) { return dma_set_mask_and_coherent(dev, mask); }
int rngd68_pci_save_state(struct pci_dev *pdev) { return pci_save_state(pdev); }
int rngd68_pci_select_bars(struct pci_dev *pdev, unsigned long flags) { return pci_select_bars(pdev, flags); }
int rngd68_pci_request_selected_regions(struct pci_dev *pdev, int bars, const char *name) { return pci_request_selected_regions(pdev, bars, name); }
void rngd68_pci_release_selected_regions(struct pci_dev *pdev, int bars) { pci_release_selected_regions(pdev, bars); }
resource_size_t rngd68_pci_resource_start(struct pci_dev *pdev, int bar) { return pci_resource_start(pdev, bar); }
resource_size_t rngd68_pci_resource_len(struct pci_dev *pdev, int bar) { return pci_resource_len(pdev, bar); }
void rngd68_dev_set_drvdata(struct device *dev, void *value) { dev_set_drvdata(dev, value); }
void *rngd68_dev_get_drvdata(const struct device *dev) { return dev_get_drvdata(dev); }
int rngd68_pci_alloc_irq_vectors(struct pci_dev *pdev, unsigned int min, unsigned int max, unsigned int flags) { return pci_alloc_irq_vectors(pdev, min, max, flags); }
int rngd68_pci_irq_vector(struct pci_dev *pdev, unsigned int vector) { return pci_irq_vector(pdev, vector); }
void rngd68_pci_free_irq_vectors(struct pci_dev *pdev) { pci_free_irq_vectors(pdev); }
int rngd68_request_threaded_irq(unsigned int irq, irq_handler_t handler, irq_handler_t thread_fn, unsigned long flags, const char *name, void *cookie) { return request_threaded_irq(irq, handler, thread_fn, flags, name, cookie); }
void rngd68_free_irq(unsigned int irq, void *cookie) { free_irq(irq, cookie); }
void rngd68_rcu_read_lock(void) { rcu_read_lock(); }
void rngd68_rcu_read_unlock(void) { rcu_read_unlock(); }
struct dma_buf *rngd68_dma_buf_get(int fd) { return dma_buf_get(fd); }
struct dma_buf_attachment *rngd68_dma_buf_attach(struct dma_buf *buf, struct device *dev) { return dma_buf_attach(buf, dev); }
struct sg_table *rngd68_dma_buf_map_attachment(struct dma_buf_attachment *attach, enum dma_data_direction dir) { return dma_buf_map_attachment(attach, dir); }
void rngd68_dma_buf_unmap_attachment(struct dma_buf_attachment *attach, struct sg_table *table, enum dma_data_direction dir) { dma_buf_unmap_attachment(attach, table, dir); }
void rngd68_dma_buf_detach(struct dma_buf *buf, struct dma_buf_attachment *attach) { dma_buf_detach(buf, attach); }
void rngd68_dma_buf_put(struct dma_buf *buf) { dma_buf_put(buf); }
void rngd68_mutex_init(struct mutex *mutex) { mutex_init(mutex); }
void rngd68_cdev_init(struct cdev *cdev, const struct file_operations *fops) { cdev_init(cdev, fops); cdev->owner = THIS_MODULE; }
int rngd68_cdev_add(struct cdev *cdev, dev_t dev, unsigned int count) { return cdev_add(cdev, dev, count); }
void rngd68_cdev_del(struct cdev *cdev) { cdev_del(cdev); }

static struct pci_driver rngd68_pci_driver;
int rngd68_register_pci_driver(const char *name, const struct pci_device_id *ids,
		int (*probe)(struct pci_dev *, const struct pci_device_id *),
		void (*remove)(struct pci_dev *))
{
	rngd68_pci_driver.name = name;
	rngd68_pci_driver.id_table = ids;
	rngd68_pci_driver.probe = probe;
	rngd68_pci_driver.remove = remove;
	return __pci_register_driver(&rngd68_pci_driver, THIS_MODULE,
				     "furiosa_rngd");
}
void rngd68_unregister_pci_driver(void)
{
	pci_unregister_driver(&rngd68_pci_driver);
}
struct device *rngd68_pci_device(struct pci_dev *pdev) { return &pdev->dev; }
u16 rngd68_pci_vendor(struct pci_dev *pdev) { return pdev->vendor; }
u16 rngd68_pci_device_id(struct pci_dev *pdev) { return pdev->device; }
u32 rngd68_pci_class(struct pci_dev *pdev) { return pdev->class; }
u16 rngd68_pci_subsystem_vendor(struct pci_dev *pdev) { return pdev->subsystem_vendor; }
u16 rngd68_pci_subsystem_device(struct pci_dev *pdev) { return pdev->subsystem_device; }
const char *rngd68_pci_name(struct pci_dev *pdev) { return pci_name(pdev); }
size_t rngd68_dma_buf_size(struct dma_buf *buf) { return buf->size; }
dev_t rngd68_inode_rdev(struct inode *inode) { return inode->i_rdev; }
struct cdev *rngd68_inode_cdev(struct inode *inode) { return inode->i_cdev; }
