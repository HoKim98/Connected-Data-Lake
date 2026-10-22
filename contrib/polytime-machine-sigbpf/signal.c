// SPDX-License-Identifier: GPL-2.0-or-later
#include "signal.h"
#ifdef __KERNEL__
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#else
#include <string.h>
#endif

enum { SCALAR = 1, CONTEXT = 2, STACK = 3, BAND = 0, BOR = 1, BXOR = 2 };
enum { VARIABLES = SIGBPF_ARGUMENTS * 64, STACK_BYTES = 512, REGISTERS = 11 };
struct node {
	sg_u32 low, high, variable;
};

struct cache {
	sg_u32 a, b, result, operation;
};

struct frame {
	sg_u32 a, b, variable, high_a, high_b, low, phase;
};

struct word {
	sg_u32 bits[64];
	sg_i32 offset;
	sg_u8 kind;
};

struct state {
	struct state *next;
	sg_u32 pc, path;
	struct word registers[REGISTERS];
	sg_u32 stack[STACK_BYTES][8];
	sg_u8 initialized[STACK_BYTES];
	sg_u8 pointer_kind[STACK_BYTES / 8];
	sg_i32 pointer_offset[STACK_BYTES / 8];
};

struct engine {
	const struct sigbpf_memory *memory;
	struct sigbpf_result *result;
	struct node *nodes;
	sg_u32 *unique;
	struct cache *cache;
	struct frame *frames;
	sg_u8 *landings;
	struct word arguments[SIGBPF_ARGUMENTS];
	struct sigbpf_options options;
	sg_u32 used, slots, covered, work;
};

static sg_u32 fail(struct engine *e, sg_u32 status)
{
	if (e->result->status == SIGBPF_ACCEPTED)
		e->result->status = status;
	return 0;
}

/* Bound symbolic work as well as bytecode traversal. */
static int spend(struct engine *e)
{
	if (++e->work > e->options.steps) {
		fail(e, SIGBPF_RESOURCE);
		return 0;
	}
#ifdef __KERNEL__
	if (!(e->work & 1023)) {
		cond_resched();
		if (fatal_signal_pending(current)) {
			fail(e, SIGBPF_RESOURCE);
			return 0;
		}
	}
#endif
	return 1;
}

static void *take(struct engine *e, size_t bytes)
{
	void *p = e->memory->allocate(e->memory->context, bytes);

	if (p)
		memset(p, 0, bytes);
	else
		fail(e, SIGBPF_RESOURCE);
	return p;
}

static void drop(struct engine *e, void *p)
{
	if (p)
		e->memory->release(e->memory->context, p);
}

static sg_u32 bucket(sg_u32 a, sg_u32 b, sg_u32 c)
{
	return (a * 0x9e3779b1U) ^ (b * 0x85ebca6bU) ^ (c * 0xc2b2ae35U);
}

static sg_u32 make_node(struct engine *e, sg_u32 v, sg_u32 lo, sg_u32 hi)
{
	sg_u32 slot, n;

	if (lo == hi)
		return lo;
	if (e->result->status)
		return 0;
	if (!spend(e))
		return 0;
	slot = bucket(v, lo, hi) & (e->slots - 1);
	while ((n = e->unique[slot])) {
		struct node *p = &e->nodes[n];

		if (!spend(e))
			return 0;
		if (p->variable == v && p->low == lo && p->high == hi)
			return n;
		slot = (slot + 1) & (e->slots - 1);
	}
	if (e->used == e->options.nodes)
		return fail(e, SIGBPF_RESOURCE);
	n = e->used++;
	e->nodes[n].variable = v;
	e->nodes[n].low = lo;
	e->nodes[n].high = hi;
	e->unique[slot] = n;
	return n;
}

/* Iterative apply keeps the kernel call stack independent of signal width. */
static sg_u32 apply(struct engine *e, sg_u32 op, sg_u32 a, sg_u32 b)
{
	sg_u32 depth = 1, last = 0;

	if (e->result->status)
		return 0;
	e->frames[0] = (struct frame){ .a = a, .b = b };
	while (depth && !e->result->status) {
		struct frame *f = &e->frames[depth - 1];
		struct cache *cache;
		sg_u32 va, vb, al, bl;

		if (!spend(e))
			return 0;
		if (!f->phase) {
			if (f->a > f->b) {
				sg_u32 t = f->a;

				f->a = f->b;
				f->b = t;
			}
			if (f->a == f->b) {
				last = op == BXOR ? 0 : f->a;
				depth--;
				continue;
			}
			if (f->a == 0) {
				last = op == BAND ? 0 : f->b;
				depth--;
				continue;
			}
			if (f->a == 1 && op != BXOR) {
				last = op == BAND ? f->b : 1;
				depth--;
				continue;
			}
			cache = &e->cache[bucket(f->a, f->b, op) &
					  (e->slots - 1)];
			if (cache->a == f->a && cache->b == f->b &&
			    cache->operation == op) {
				last = cache->result;
				depth--;
				continue;
			}
			va = f->a < 2 ? VARIABLES : e->nodes[f->a].variable;
			vb = f->b < 2 ? VARIABLES : e->nodes[f->b].variable;
			f->variable = va < vb ? va : vb;
			al = va == f->variable ? e->nodes[f->a].low : f->a;
			bl = vb == f->variable ? e->nodes[f->b].low : f->b;
			f->high_a = va == f->variable ? e->nodes[f->a].high :
							f->a;
			f->high_b = vb == f->variable ? e->nodes[f->b].high :
							f->b;
			f->phase = 1;
			if (depth > VARIABLES)
				return fail(e, SIGBPF_RESOURCE);
			e->frames[depth++] = (struct frame){ .a = al, .b = bl };
		} else if (f->phase == 1) {
			f->low = last;
			f->phase = 2;
			if (depth > VARIABLES)
				return fail(e, SIGBPF_RESOURCE);
			e->frames[depth++] = (struct frame){ .a = f->high_a,
							     .b = f->high_b };
		} else {
			last = make_node(e, f->variable, f->low, last);
			cache = &e->cache[bucket(f->a, f->b, op) &
					  (e->slots - 1)];
			*cache = (struct cache){ f->a, f->b, last, op };
			depth--;
		}
	}
	return last;
}

static sg_u32 invert(struct engine *e, sg_u32 a)
{
	return apply(e, BXOR, a, 1);
}

static void literal(struct word *w, sg_u64 x)
{
	unsigned int i;

	memset(w, 0, sizeof(*w));
	w->kind = SCALAR;
	for (i = 0; i < 64; i++)
		w->bits[i] = (x >> i) & 1;
}

static sg_u32 equal(struct engine *e, const struct word *a,
		    const struct word *b, unsigned int width)
{
	sg_u32 different = 0;
	unsigned int i;

	for (i = 0; i < width; i++)
		different = apply(e, BOR, different,
				  apply(e, BXOR, a->bits[i], b->bits[i]));
	return invert(e, different);
}

static sg_u32 less(struct engine *e, const struct word *a, const struct word *b,
		   unsigned int width, int sign)
{
	unsigned int i;
	sg_u32 result = 0;

	for (i = 0; i < width; i++) {
		sg_u32 av = a->bits[i], bv = b->bits[i], same;

		if (sign && i == width - 1) {
			av = invert(e, av);
			bv = invert(e, bv);
		}
		same = invert(e, apply(e, BXOR, av, bv));
		result = apply(e, BOR, apply(e, BAND, invert(e, av), bv),
			       apply(e, BAND, same, result));
	}
	return result;
}

static void add(struct engine *e, struct word *a, const struct word *b,
		unsigned int width, int subtract)
{
	sg_u32 carry = subtract;
	unsigned int i;

	for (i = 0; i < width; i++) {
		sg_u32 av = a->bits[i],
		       bv = subtract ? invert(e, b->bits[i]) : b->bits[i];
		sg_u32 x = apply(e, BXOR, av, bv);

		a->bits[i] = apply(e, BXOR, x, carry);
		carry = apply(e, BOR, apply(e, BAND, av, bv),
			      apply(e, BAND, x, carry));
	}
}

static void assignment(struct engine *e, sg_u32 bad, const struct word *output)
{
	unsigned char values[VARIABLES] = { 0 };
	unsigned int i, a;

	while (bad > 1) {
		const struct node *n = &e->nodes[bad];

		values[n->variable] = n->low == 0;
		bad = n->low ? n->low : n->high;
	}
	for (i = 0; i < 64; i++) {
		sg_u32 bit = output->bits[i];

		for (a = 0; a < SIGBPF_ARGUMENTS; a++)
			e->result->arguments[a] |=
				(sg_u64)values[i * SIGBPF_ARGUMENTS + a] << i;
		while (bit > 1) {
			const struct node *n = &e->nodes[bit];

			bit = values[n->variable] ? n->high : n->low;
		}
		e->result->output |= (sg_u64)bit << i;
	}
}

static int finish(struct engine *e, struct state *s,
		  const struct sigbpf_rule *rules, sg_u32 count)
{
	sg_u32 r;

	if (s->registers[0].kind != SCALAR)
		return fail(e, SIGBPF_INSTRUCTION);
	for (r = 0; r < count; r++) {
		const struct sigbpf_rule *rule = &rules[r];
		sg_u32 condition = s->path, different = 0;
		unsigned int i, j;

		for (j = 0; j < rule->condition_count; j++) {
			const struct sigbpf_condition *c = &rule->conditions[j];

			for (i = 0; i < 64; i++)
				if ((c->mask >> i) & 1) {
					sg_u32 bit = e->arguments[c->argument]
							     .bits[i];
					condition =
						apply(e, BAND, condition,
						      ((c->value >> i) & 1) ?
							      bit :
							      invert(e, bit));
				}
		}
		for (i = 0; i < 64; i++) {
			sg_u32 bit = (rule->expected >> i) & 1;

			for (j = 0; j < rule->projection_count; j++) {
				const struct sigbpf_projection *p =
					&rule->projections[j];
				const struct word *w =
					p->value == SIGBPF_OUTPUT ?
						&s->registers[0] :
						&e->arguments[p->value];
				if (i + p->shift < 64 && ((p->mask >> i) & 1))
					bit = apply(e, BXOR, bit,
						    w->bits[i + p->shift]);
			}
			different = apply(e, BOR, different, bit);
		}
		different = apply(e, BAND, condition, different);
		if (e->result->status)
			return 0;
		if (different) {
			e->result->rule = r;
			assignment(e, different, &s->registers[0]);
			fail(e, SIGBPF_SIGNAL);
			return 0;
		}
	}
	e->covered = apply(e, BOR, e->covered, s->path);
	return !e->result->status;
}

static sg_u32 read32(const unsigned char *p)
{
	return (sg_u32)p[0] | (sg_u32)p[1] << 8 | (sg_u32)p[2] << 16 |
	       (sg_u32)p[3] << 24;
}

static int memory_op(struct engine *e, struct state *s, sg_u8 code,
		     unsigned int dst, unsigned int src, sg_i16 off, sg_i32 imm)
{
	unsigned int width, i, j, cls = code & 7;
	struct word immediate, *base, *value;
	sg_i32 at;

	if ((code & 0xe0) != 0x60)
		return fail(e, SIGBPF_INSTRUCTION);
	width = (code & 0x18) == 0  ? 4 :
		(code & 0x18) == 8  ? 2 :
		(code & 0x18) == 16 ? 1 :
				      8;
	base = &s->registers[cls == 1 ? src : dst];
	at = base->offset + off;
	if (base->kind == CONTEXT && cls == 1 && at >= 0 &&
	    at + width <= SIGBPF_ARGUMENTS * 8) {
		struct word *out = &s->registers[dst];

		literal(out, 0);
		for (i = 0; i < width; i++)
			for (j = 0; j < 8; j++)
				out->bits[i * 8 + j] =
					e->arguments[(at + i) / 8]
						.bits[((at + i) % 8) * 8 + j];
		return 1;
	}
	if (base->kind != STACK || at < -STACK_BYTES || at + (sg_i32)width > 0)
		return fail(e, SIGBPF_INSTRUCTION);
	at += STACK_BYTES;
	if (cls == 1) {
		struct word *out = &s->registers[dst];

		for (i = 0; i < width; i++)
			if (!s->initialized[at + i])
				return fail(e, SIGBPF_INSTRUCTION);
		literal(out, 0);
		if (width == 8 && at % 8 == 0 && s->pointer_kind[at / 8]) {
			out->kind = s->pointer_kind[at / 8];
			out->offset = s->pointer_offset[at / 8];
			return 1;
		}
		for (i = 0; i < width; i++) {
			if (s->pointer_kind[(at + i) / 8])
				return fail(e, SIGBPF_INSTRUCTION);
			for (j = 0; j < 8; j++)
				out->bits[i * 8 + j] = s->stack[at + i][j];
		}
	} else {
		literal(&immediate, (sg_u64)(long long)imm);
		value = cls == 2 ? &immediate : &s->registers[src];
		if (!value->kind)
			return fail(e, SIGBPF_INSTRUCTION);
		if (value->kind != SCALAR && (width != 8 || at % 8))
			return fail(e, SIGBPF_INSTRUCTION);
		for (i = 0; i < width; i++) {
			unsigned int cell = (at + i) / 8;

			if (s->pointer_kind[cell]) {
				memset(&s->initialized[cell * 8], 0, 8);
				s->pointer_kind[cell] = 0;
			}
		}
		for (i = 0; i < width; i++) {
			s->initialized[at + i] = 1;
			for (j = 0; j < 8; j++)
				s->stack[at + i][j] = value->bits[i * 8 + j];
		}
		if (value->kind != SCALAR) {
			s->pointer_kind[at / 8] = value->kind;
			s->pointer_offset[at / 8] = value->offset;
		}
	}
	return 1;
}

static int alu(struct engine *e, struct state *s, sg_u8 code, unsigned int dst,
	       unsigned int src, sg_i32 imm)
{
	struct word immediate, source, original;
	struct word *a = &s->registers[dst];
	unsigned int i, j, width = (code & 7) == 4 ? 32 : 64, op = code & 0xf0;

	literal(&immediate, (sg_u64)(long long)imm);
	source = code & 8 ? s->registers[src] : immediate;
	if (op == 0xd0) {
		unsigned int n = (unsigned int)imm;

		if ((code != 0xd4 && code != 0xdc) || a->kind != SCALAR ||
		    (n != 16 && n != 32 && n != 64))
			return fail(e, SIGBPF_INSTRUCTION);
		original = *a;
		for (i = 0; i < n; i++)
			a->bits[i] =
				code & 8 ?
					original.bits[(n / 8 - 1 - i / 8) * 8 +
						      i % 8] :
					original.bits[i];
		for (i = n; i < 64; i++)
			a->bits[i] = 0;
		return 1;
	}
	if (op == 0xb0) {
		if (!source.kind || (width == 32 && source.kind != SCALAR))
			return fail(e, SIGBPF_INSTRUCTION);
		*a = source;
	} else if (a->kind != SCALAR) {
		long long at = (long long)a->offset +
			       (op == 0x10 ? -(long long)imm : imm);
		if ((a->kind != CONTEXT && a->kind != STACK) || width != 64 ||
		    (code & 8) || (op != 0 && op != 0x10) || at < -512 ||
		    at > 40)
			return fail(e, SIGBPF_INSTRUCTION);
		a->offset = (sg_i32)at;
	} else {
		if (source.kind != SCALAR)
			return fail(e, SIGBPF_INSTRUCTION);
		if (op == 0 || op == 0x10) {
			add(e, a, &source, width, op == 0x10);
		} else if (op == 0x40 || op == 0x50 || op == 0xa0) {
			unsigned int operation = op == 0x40 ? BOR :
					     op == 0x50 ? BAND :
							  BXOR;

			for (i = 0; i < width; i++)
				a->bits[i] = apply(e, operation, a->bits[i],
						   source.bits[i]);
		} else if (op == 0x80) {
			original = *a;
			literal(a, 0);
			add(e, a, &original, width, 1);
		} else if (op == 0x20) {
			original = *a;
			literal(a, 0);
			for (j = 0; j < width; j++) {
				struct word row;

				literal(&row, 0);
				for (i = j; i < width; i++)
					row.bits[i] = apply(e, BAND,
							    original.bits[i - j],
							    source.bits[j]);
				add(e, a, &row, width, 0);
				if (e->result->status)
					return 0;
			}
		} else if (op == 0x60 || op == 0x70 || op == 0xc0) {
			unsigned int levels = width == 64 ? 6 : 5;

			/* The ISA masks a register shift to five or six low bits. */
			for (j = 0; j < levels; j++) {
				unsigned int distance = 1U << j;
				sg_u32 selected = source.bits[j],
				       other = invert(e, selected);

				original = *a;
				for (i = 0; i < width; i++) {
					sg_u32 moved, taken, kept;

					if (op == 0x60)
						moved = i < distance ? 0 :
							original.bits[i - distance];
					else if (i + distance < width)
						moved = original.bits[i + distance];
					else
						moved = op == 0xc0 ? original.bits[width - 1] : 0;
					taken = apply(e, BAND, selected, moved);
					kept = apply(e, BAND, other, original.bits[i]);
					a->bits[i] = apply(e, BOR, taken, kept);
				}
			}
		} else {
			return fail(e, SIGBPF_INSTRUCTION);
		}
	}
	if (width == 32)
		for (i = 32; i < 64; i++)
			a->bits[i] = 0;
	return !e->result->status;
}

static sg_u32 jump_condition(struct engine *e, const struct word *a,
			     const struct word *b, unsigned int op,
			     unsigned int width)
{
	sg_u32 condition;
	unsigned int i;

	if (op == 0x10 || op == 0x50) {
		condition = equal(e, a, b, width);
		return op == 0x50 ? invert(e, condition) : condition;
	}
	if (op == 0x40) {
		condition = 0;
		for (i = 0; i < width; i++) {
			sg_u32 bit = apply(e, BAND, a->bits[i], b->bits[i]);

			condition = apply(e, BOR, condition, bit);
		}
		return condition;
	}
	if (op == 0xa0 || op == 0xc0 || op == 0x30 || op == 0x70) {
		condition = less(e, a, b, width, op == 0xc0 || op == 0x70);
		return op == 0x30 || op == 0x70 ? invert(e, condition) : condition;
	}
	if (op == 0x20 || op == 0x60 || op == 0xb0 || op == 0xd0) {
		condition = less(e, b, a, width, op == 0x60 || op == 0xd0);
		return op == 0xb0 || op == 0xd0 ? invert(e, condition) : condition;
	}
	return fail(e, SIGBPF_INSTRUCTION);
}

static int split_path(struct engine *e, struct state *s, struct state **pending,
		      sg_u32 target, sg_u32 condition)
{
	sg_u32 taken = apply(e, BAND, s->path, condition);
	sg_u32 rest = apply(e, BAND, s->path, invert(e, condition));
	struct state *branch;

	if (e->result->status)
		return 0;
	if (taken && rest) {
		if (++e->result->paths > e->options.paths)
			return fail(e, SIGBPF_RESOURCE);
		branch = take(e, sizeof(*branch));
		if (!branch)
			return 0;
		memcpy(branch, s, sizeof(*branch));
		branch->pc = target;
		branch->path = taken;
		branch->next = *pending;
		*pending = branch;
	} else if (taken) {
		s->pc = target;
		s->path = taken;
		return 1;
	}
	s->pc++;
	s->path = rest;
	return 1;
}

static int walk(struct engine *e, const unsigned char *image, sg_u32 count,
		const struct sigbpf_rule *rules, sg_u32 rule_count)
{
	struct state *pending = take(e, sizeof(*pending));

	if (!pending)
		return 0;
	pending->path = 1;
	pending->registers[1].kind = CONTEXT;
	pending->registers[10].kind = STACK;
	e->result->paths = 1;
	while (pending && !e->result->status) {
		struct state *s = pending;

		pending = s->next;
		while (s->path && !e->result->status) {
			const unsigned char *p;
			sg_u8 code;
			unsigned int dst, src, cls, op;
			sg_i16 off;
			sg_i32 imm;

			if (s->pc >= count || !e->landings[s->pc]) {
				fail(e, SIGBPF_INSTRUCTION);
				break;
			}
			e->result->instruction = s->pc;
			if (++e->result->steps > e->options.steps) {
				fail(e, SIGBPF_RESOURCE);
				break;
			}
			if (!spend(e))
				break;
			p = &image[(size_t)s->pc * 8];
			code = p[0];
			dst = p[1] & 15;
			src = p[1] >> 4;
			cls = code & 7;
			op = code & 0xf0;
			off = (sg_i16)((sg_u16)p[2] | (sg_u16)p[3] << 8);
			imm = (sg_i32)read32(p + 4);
			if (dst >= REGISTERS || src >= REGISTERS) {
				fail(e, SIGBPF_INSTRUCTION);
				break;
			}
			if (code == 0x18) {
				if (src || off || s->pc + 1 >= count ||
				    read32(p + 8)) {
					fail(e, SIGBPF_INSTRUCTION);
					break;
				}
				literal(&s->registers[dst],
					(sg_u64)read32(p + 4) |
						(sg_u64)read32(p + 12) << 32);
				s->pc += 2;
			} else if (cls >= 1 && cls <= 3) {
				if (!memory_op(e, s, code, dst, src, off, imm))
					break;
				s->pc++;
			} else if (cls == 4 || cls == 7) {
				if (off || !alu(e, s, code, dst, src, imm)) {
					fail(e, SIGBPF_INSTRUCTION);
					break;
				}
				s->pc++;
			} else if (cls == 5 || cls == 6) {
				struct word b;
				sg_u32 condition = 1, target;
				unsigned int width = cls == 6 ? 32 : 64;

				if (code == 0x95) {
					finish(e, s, rules, rule_count);
					break;
				}
				if (op == 0x80 || op == 0x90 || off < 0) {
					fail(e, SIGBPF_INSTRUCTION);
					break;
				}
				target = s->pc + 1 + (unsigned int)off;
				if (target >= count || !e->landings[target]) {
					fail(e, SIGBPF_INSTRUCTION);
					break;
				}
				if (op == 0) {
					if (code != 0x05) {
						fail(e, SIGBPF_INSTRUCTION);
						break;
					}
					s->pc = target;
					continue;
				}
				literal(&b, (sg_u64)(long long)imm);
				if (code & 8)
					b = s->registers[src];
				if (b.kind != SCALAR ||
				    s->registers[dst].kind != SCALAR) {
					fail(e, SIGBPF_INSTRUCTION);
					break;
				}
				condition = jump_condition(e, &s->registers[dst],
							   &b, op, width);
				if (!split_path(e, s, &pending, target, condition))
					break;
			} else {
				fail(e, SIGBPF_INSTRUCTION);
				break;
			}
		}
		drop(e, s);
	}
	while (pending) {
		struct state *next = pending->next;

		drop(e, pending);
		pending = next;
	}
	if (!e->result->status && e->covered != 1)
		fail(e, SIGBPF_INSTRUCTION);
	return !e->result->status;
}

int sigbpf_admit(const unsigned char *image, sg_u32 count,
		 const struct sigbpf_rule *rules, sg_u32 rule_count,
		 const struct sigbpf_options *options,
		 const struct sigbpf_memory *memory,
		 struct sigbpf_result *result)
{
	struct engine *e;
	sg_u32 i, j, slots = 1;

	if (!result)
		return SIGBPF_SCHEMA;
	memset(result, 0, sizeof(*result));
	if (!image || !rules || !options || !memory || !memory->allocate ||
	    !memory->release || !count || count > 65536 || !rule_count ||
	    rule_count > 64 || options->nodes < 512 ||
	    options->nodes > 1048576 || !options->paths ||
	    options->paths > 1024 || !options->steps ||
	    options->steps > 10000000 || options->reserved)
		return result->status = SIGBPF_SCHEMA;
	for (i = 0; i < rule_count; i++) {
		if (rules[i].condition_count > SIGBPF_TERMS ||
		    !rules[i].projection_count ||
		    rules[i].projection_count > SIGBPF_TERMS)
			return result->status = SIGBPF_SCHEMA;
		for (j = 0; j < rules[i].condition_count; j++)
			if (rules[i].conditions[j].argument >=
				    SIGBPF_ARGUMENTS ||
			    rules[i].conditions[j].reserved ||
			    (rules[i].conditions[j].value &
			     ~rules[i].conditions[j].mask))
				return result->status = SIGBPF_SCHEMA;
		for (j = 0; j < rules[i].projection_count; j++)
			if (rules[i].projections[j].value > SIGBPF_OUTPUT ||
			    rules[i].projections[j].shift >= 64)
				return result->status = SIGBPF_SCHEMA;
	}
	e = memory->allocate(memory->context, sizeof(*e));
	if (!e)
		return result->status = SIGBPF_RESOURCE;
	memset(e, 0, sizeof(*e));
	e->memory = memory;
	e->result = result;
	e->options = *options;
	e->used = 2;
	while (slots < options->nodes * 2)
		slots <<= 1;
	e->slots = slots;
	e->nodes = take(e, sizeof(*e->nodes) * options->nodes);
	e->unique = take(e, sizeof(*e->unique) * slots);
	e->cache = take(e, sizeof(*e->cache) * slots);
	e->frames = take(e, sizeof(*e->frames) * (VARIABLES + 1));
	e->landings = take(e, count);
	if (result->status)
		goto done;
	for (i = 0; i < count; i++) {
		e->landings[i] = 1;
		if (image[(size_t)i * 8] == 0x18) {
			if (++i == count) {
				fail(e, SIGBPF_INSTRUCTION);
				goto done;
			}
		}
	}
	for (i = 0; i < 64; i++)
		for (j = 0; j < SIGBPF_ARGUMENTS; j++) {
			e->arguments[j].kind = SCALAR;
			e->arguments[j].bits[i] =
				make_node(e, i * SIGBPF_ARGUMENTS + j, 0, 1);
		}
	walk(e, image, count, rules, rule_count);
done:
	result->nodes = e->used;
	drop(e, e->landings);
	drop(e, e->frames);
	drop(e, e->cache);
	drop(e, e->unique);
	drop(e, e->nodes);
	memory->release(memory->context, e);
	return result->status;
}

void sigbpf_hold_rule(struct sigbpf_rule *r)
{
	memset(r, 0, sizeof(*r));
	r->conditions[0] = (struct sigbpf_condition){ .argument = 0,
						      .mask = 1,
						      .value = 1 };
	r->conditions[1] = (struct sigbpf_condition){ .argument = 1,
						      .mask = 1,
						      .value = 0 };
	r->projections[0] = (struct sigbpf_projection){ .value = SIGBPF_OUTPUT,
							.mask = ~(sg_u64)0 };
	r->projections[1] =
		(struct sigbpf_projection){ .value = 0, .mask = ~(sg_u64)0 };
	r->condition_count = 2;
	r->projection_count = 2;
}

void sigbpf_pair_rule(struct sigbpf_rule *r)
{
	unsigned int i;

	memset(r, 0, sizeof(*r));
	for (i = 0; i < 4; i++)
		r->projections[i] = (struct sigbpf_projection){
			.value = i < 2 ? SIGBPF_OUTPUT : 0,
			.mask = 0xffffffffU,
			.shift = (i & 1) * 32
		};
	r->projection_count = 4;
}
