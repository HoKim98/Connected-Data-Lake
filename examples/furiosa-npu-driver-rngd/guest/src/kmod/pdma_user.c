// SPDX-License-Identifier: GPL-2.0
// Pin one userspace PDMA region and expose its PCI DMA segments to Rust.
#include <linux/dma-mapping.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/mmu_notifier.h>
#include <linux/jiffies.h>
#include <linux/overflow.h>
#include <linux/scatterlist.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#define FURIOSA_USER_MAP_MAX_BYTES (32U * 1024U * 1024U)
#define FURIOSA_USER_DESC_MAX_BYTES 0x00ffffffU

struct furiosa_user_segment {
	u64 address;
	u32 length;
};

struct furiosa_user_map {
	struct device *device;
	struct page **pages;
	struct sg_table table;
	struct furiosa_user_segment *segments;
	struct mm_struct *mm;
	struct mmu_interval_notifier interval;
	bool interval_registered;
	bool invalidated;
	unsigned int page_count;
	unsigned int first_offset;
	unsigned int segment_count;
	enum dma_data_direction direction;
};

/*
 * A protection change (mprotect, NUMA hinting, the write protection fork
 * puts on a private range, soft-dirty tracking) keeps every page the range
 * maps, and a pinned page stays in place. Every other event marks the map
 * stale, and the next request over the range pins it again.
 */
static bool furiosa_user_map_invalidate(
	struct mmu_interval_notifier *interval,
	const struct mmu_notifier_range *range, unsigned long cur_seq)
{
	struct furiosa_user_map *map = container_of(interval,
					struct furiosa_user_map, interval);

	(void)cur_seq;
	switch (range->event) {
	case MMU_NOTIFY_PROTECTION_VMA:
	case MMU_NOTIFY_PROTECTION_PAGE:
	case MMU_NOTIFY_SOFT_DIRTY:
		return true;
	default:
		WRITE_ONCE(map->invalidated, true);
		return true;
	}
}

static const struct mmu_interval_notifier_ops furiosa_user_map_ops = {
	.invalidate = furiosa_user_map_invalidate,
};

/*
 * Device-written anonymous folios take the dirty bit as the atomic flag
 * anonymous memory keeps; file-backed folios take it under the folio lock,
 * as unpin_user_pages_dirty_lock marks them.
 */
static void furiosa_user_map_unpin(struct page **pages, unsigned int count,
				   bool written)
{
	unsigned int index;

	for (index = 0; written && index < count; index++) {
		struct folio *folio = page_folio(pages[index]);

		if (folio_test_dirty(folio))
			continue;
		if (folio_test_anon(folio))
			folio_mark_dirty(folio);
		else
			folio_mark_dirty_lock(folio);
	}
	unpin_user_pages(pages, count);
}

int furiosa_user_map_valid(void *opaque)
{
	struct furiosa_user_map *map = opaque;

	return map && map->interval_registered && !READ_ONCE(map->invalidated);
}

void furiosa_user_map_destroy(void *opaque)
{
	struct furiosa_user_map *map = opaque;

	if (!map)
		return;
	if (map->interval_registered)
		mmu_interval_notifier_remove(&map->interval);
	dma_unmap_sgtable(map->device, &map->table, map->direction, 0);
	sg_free_table(&map->table);
	furiosa_user_map_unpin(map->pages, map->page_count,
			       map->direction == DMA_FROM_DEVICE);
	kvfree(map->pages);
	kvfree(map->segments);
	mmdrop(map->mm);
	kfree(map);
}

int furiosa_user_map_matches(void *opaque)
{
	struct furiosa_user_map *map = opaque;

	return map && map->mm == current->mm &&
		!READ_ONCE(map->invalidated);
}

/*
 * Syncs the pinned pages for the device. A kept map answers its range
 * through furiosa_user_map_matches before a request takes it, and a fresh
 * map holds the pages its own pin found.
 */
int furiosa_user_map_sync_for_device(void *opaque)
{
	struct furiosa_user_map *map = opaque;

	if (!map)
		return -EINVAL;
	dma_sync_sgtable_for_device(map->device, &map->table,
				    map->direction);
	return 0;
}

int furiosa_user_map_sync_for_cpu(void *opaque)
{
	struct furiosa_user_map *map = opaque;

	if (!map)
		return -EINVAL;
	dma_sync_sgtable_for_cpu(map->device, &map->table,
				 map->direction);
	return 0;
}

static int furiosa_user_map_create_owned(struct device *device, unsigned long user,
			    size_t length, unsigned int direction, bool cached,
			    void **answer)
{
	struct furiosa_user_map *map;
	struct scatterlist *segment;
	unsigned long end, first;
	unsigned int page_count, offset, index, count;
	int pinned, result;
	const char *stage = "arguments";

	if (!answer || !device || !user || !length ||
	    length > FURIOSA_USER_MAP_MAX_BYTES ||
	    direction > 1 || check_add_overflow(user, length - 1, &end))
		return -EINVAL;
	*answer = NULL;
	first = user & PAGE_MASK;
	offset = offset_in_page(user);
	page_count = DIV_ROUND_UP(offset + length, PAGE_SIZE);
	stage = "map_alloc";
	map = kzalloc(sizeof(*map), GFP_KERNEL);
	if (!map)
		return -ENOMEM;
	map->mm = current->mm;
	if (!map->mm) {
		result = -EINVAL;
		goto free_map;
	}
	mmgrab(map->mm);
	if (cached) {
		stage = "notifier_insert";
		result = mmu_interval_notifier_insert(&map->interval, map->mm,
					      user, length,
					      &furiosa_user_map_ops);
		if (result)
			goto free_map;
		map->interval_registered = true;
	}
	map->device = device;
	map->page_count = page_count;
	map->first_offset = offset;
	map->direction = direction ? DMA_FROM_DEVICE : DMA_TO_DEVICE;
	stage = "page_array";
	map->pages = kvmalloc_array(page_count, sizeof(*map->pages), GFP_KERNEL);
	if (!map->pages) {
		result = -ENOMEM;
		goto free_map;
	}
	stage = "pin_pages";
	pinned = pin_user_pages_fast(first, page_count,
				     (cached ? FOLL_LONGTERM : 0) |
				     (direction ? FOLL_WRITE : 0),
				     map->pages);
	if (pinned != page_count) {
		if (pinned > 0)
			unpin_user_pages(map->pages, pinned);
		result = pinned < 0 ? pinned : -EFAULT;
		goto free_pages;
	}
	stage = "sg_table";
	result = sg_alloc_table_from_pages_segment(&map->table, map->pages,
			page_count, offset, length,
			FURIOSA_USER_DESC_MAX_BYTES, GFP_KERNEL);
	if (result)
		goto unpin_pages;
	stage = "dma_map";
	result = dma_map_sgtable(device, &map->table, map->direction, 0);
	if (result)
		goto free_table;
	/* dma_map_sgtable may merge input entries beyond PLDA's 24-bit length. */
	stage = "segment_bounds";
	count = 0;
	for_each_sg(map->table.sgl, segment, map->table.nents, index) {
		dma_addr_t address = sg_dma_address(segment);
		unsigned int size = sg_dma_len(segment);
		unsigned int pieces;

		if (!size || address >= (1ULL << 47) ||
		    address + size > (1ULL << 47)) {
			result = -ERANGE;
			goto unmap_table;
		}
		pieces = 1 + (size - 1) / FURIOSA_USER_DESC_MAX_BYTES;
		if (pieces > U32_MAX - count) {
			result = -E2BIG;
			goto unmap_table;
		}
		count += pieces;
	}
	map->segment_count = count;
	if (!count) {
		result = -E2BIG;
		goto unmap_table;
	}
	stage = "segment_array";
	map->segments = kvmalloc_array(count,
				 sizeof(*map->segments), GFP_KERNEL);
	if (!map->segments) {
		result = -ENOMEM;
		goto unmap_table;
	}
	count = 0;
	for_each_sg(map->table.sgl, segment, map->table.nents, index) {
		dma_addr_t address = sg_dma_address(segment);
		unsigned int size = sg_dma_len(segment);

		while (size) {
			unsigned int piece = min(size,
					FURIOSA_USER_DESC_MAX_BYTES);

			map->segments[count].address = address;
			map->segments[count].length = piece;
			count++;
			address += piece;
			size -= piece;
		}
	}
	/*
	 * The pin itself raises events on its own range: unsharing a page a
	 * fork left shared, breaking copy-on-write for a device write, moving
	 * a page out of a movable zone. Each page the pin answers is the page
	 * the range maps once the pin returns, so the map matches its range
	 * from here on.
	 */
	if (cached)
		WRITE_ONCE(map->invalidated, false);
	*answer = map;
	return map->segment_count;

unmap_table:
	dma_unmap_sgtable(device, &map->table, map->direction, 0);
free_table:
	sg_free_table(&map->table);
unpin_pages:
	unpin_user_pages(map->pages, page_count);
free_pages:
	kvfree(map->pages);
free_map:
	if (map->interval_registered)
		mmu_interval_notifier_remove(&map->interval);
	if (map->mm)
		mmdrop(map->mm);
	kfree(map);
	if (!cached)
		pr_err("user_map: request stage=%s result=%d bytes=%zu direction=%u\n",
		       stage, result, length, direction);
	return result;
}

int furiosa_user_map_create(struct device *device, unsigned long user,
			    size_t length, unsigned int direction, void **answer)
{
	return furiosa_user_map_create_owned(device, user, length, direction,
					   true, answer);
}

int furiosa_user_map_create_request(struct device *device, unsigned long user,
			    size_t length, unsigned int direction, void **answer)
{
	return furiosa_user_map_create_owned(device, user, length, direction,
					   false, answer);
}

int furiosa_user_map_segment(void *opaque, unsigned int index,
			     u64 *address, u32 *length)
{
	struct furiosa_user_map *map = opaque;

	if (!map || !address || !length || index >= map->segment_count)
		return -EINVAL;
	*address = map->segments[index].address;
	*length = map->segments[index].length;
	return 0;
}

/*
 * A module-owned queue joins every channel completion before code release.
 * Its workers run at high priority, as the vendor's per-channel completion
 * queues do (npu_pdma.c:1021,1038): a completion poll beside spinning
 * submission threads keeps its processor.
 */
static struct workqueue_struct *furiosa_pdma_completion_wq;

struct furiosa_pdma_work {
	struct work_struct work;
	void *owner;
	void (*complete)(void *);
};

static void furiosa_pdma_work_run(struct work_struct *work)
{
	struct furiosa_pdma_work *request = container_of(work,
					struct furiosa_pdma_work, work);

	request->complete(request->owner);
	kfree(request);
}

int furiosa_pdma_async_init(void)
{
	furiosa_pdma_completion_wq = alloc_workqueue("rngd-pdma",
					WQ_UNBOUND | WQ_HIGHPRI | WQ_MEM_RECLAIM, 0);
	return furiosa_pdma_completion_wq ? 0 : -ENOMEM;
}

void furiosa_pdma_async_stop(void)
{
	if (furiosa_pdma_completion_wq) {
		destroy_workqueue(furiosa_pdma_completion_wq);
		furiosa_pdma_completion_wq = NULL;
	}
}

void *furiosa_pdma_work_create(void *owner, void (*complete)(void *))
{
	struct furiosa_pdma_work *request;

	if (!furiosa_pdma_completion_wq)
		return NULL;
	request = kmalloc(sizeof(*request), GFP_KERNEL);
	if (!request)
		return NULL;
	INIT_WORK(&request->work, furiosa_pdma_work_run);
	request->owner = owner;
	request->complete = complete;
	return request;
}

void furiosa_pdma_work_schedule(void *opaque)
{
	struct furiosa_pdma_work *request = opaque;

	queue_work(furiosa_pdma_completion_wq, &request->work);
}

void furiosa_pdma_work_free(void *opaque)
{
	kfree(opaque);
}

void *furiosa_table_page(size_t bytes)
{
	return kvzalloc(bytes, GFP_KERNEL);
}

void furiosa_table_free(void *page)
{
	kvfree(page);
}

void *furiosa_capture_alloc(size_t bytes)
{
	return kvzalloc(bytes, GFP_KERNEL);
}

void furiosa_capture_free(void *buffer)
{
	kvfree(buffer);
}

/* Copies `length` bytes from `offset` of a pinned user region. */
int furiosa_user_map_copy(void *opaque, size_t offset, void *target, size_t length)
{
	struct furiosa_user_map *map = opaque;
	size_t done = 0;

	if (!map || !target)
		return -EINVAL;
	while (done < length) {
		size_t at = map->first_offset + offset + done;
		unsigned int index = at >> PAGE_SHIFT;
		size_t within = offset_in_page(at);
		size_t count = min_t(size_t, PAGE_SIZE - within, length - done);
		void *mapped;

		if (index >= map->page_count)
			return -ERANGE;
		mapped = kmap_local_page(map->pages[index]);
		memcpy((u8 *)target + done, (u8 *)mapped + within, count);
		kunmap_local(mapped);
		done += count;
	}
	return 0;
}
