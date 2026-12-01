/* Original Bee OS laboratory bootstrap, adapted from v0.4.7.
 * Multiboot 1 raw image; sparse 4 KiB identity map, NX and CR0.WP.
 * Not a secure boot implementation. No untrusted code may run here.
 */
.section .multiboot,"a",@progbits
.align 4
.long 0x1badb002, 0x00010003, -(0x1badb002+0x00010003)
.long 0x100000, 0x100000, __load_end, __bss_end, _start

.section .text,"ax",@progbits
.code32
.global _start
_start:
    cli
    cld
    cmpl $0x2badb002,%eax
    jne halt32
    lgdt gdt_ptr
    ljmp $0x18,$entry32
entry32:
    mov $0x10,%ax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    mov $stack_top,%esp
    /* QEMU Multiboot laboratory profile: boot metadata in conventional RAM.
     * Copy before enabling sparse paging; no bootloader pointer survives.
     * Reject modules (not yet reserved individually) and missing/truncated maps.
     */
    cmp $0x1000,%ebx
    jb halt32
    cmp $0x100000-52,%ebx
    ja halt32
    testl $0x40,(%ebx)
    jz halt32
    testl $8,(%ebx)
    jz 7f
    cmpl $0,20(%ebx)
    jne halt32
7:  mov 44(%ebx),%ecx
    test %ecx,%ecx
    jz halt32
    cmp $4096,%ecx
    ja halt32
    mov 48(%ebx),%esi
    cmp $0x1000,%esi
    jb halt32
    mov %esi,%eax
    add %ecx,%eax
    jc halt32
    cmp $0x100000,%eax
    ja halt32
    mov %ecx,boot_mmap_len
    mov $boot_mmap,%edi
    rep movsb
.if BEE_FAULT_TEST == 5
    movl $0,boot_mmap       /* malformed entry size; guest must reject */
.endif
    mov $0x3f9,%dx
    xor %al,%al
    outb %al,%dx
    mov $0x3fb,%dx
    mov $0x80,%al
    outb %al,%dx
    mov $0x3f8,%dx
    mov $1,%al
    outb %al,%dx
    mov $0x3f9,%dx
    xor %al,%al
    outb %al,%dx
    mov $0x3fb,%dx
    mov $3,%al
    outb %al,%dx
    mov $0x3fc,%dx
    mov $0xb,%al
    outb %al,%dx
    mov $0x80000000,%eax
    cpuid
    cmp $0x80000001,%eax
    jb halt32
    mov $0x80000001,%eax
    cpuid
    bt $29,%edx
    jnc halt32
    bt $20,%edx
    jnc halt32                 /* NX is mandatory; no insecure fallback. */
    /* Explicitly clear all five early page tables. */
    mov $pml4,%edi
    xor %eax,%eax
    mov $(5*4096/4),%ecx
    rep stosl
    mov $pdpt,%eax
    or $3,%eax
    mov %eax,pml4
    mov $pd,%eax
    or $3,%eax
    mov %eax,pdpt
    mov $pt,%eax
    or $3,%eax
    mov %eax,pd
    mov $scratch_pt,%eax
    or $3,%eax
    mov %eax,pd+8           /* empty scratch PT at virtual 2 MiB */
    /* Only map image pages in the first 2 MiB, no broad physical alias.
     * Multiboot header and rodata: R/NX; text: RX; data/BSS: RW/NX.
     * Page-table pages themselves are RW/NX; this is not ring-0 isolation.
     */
    mov $0x100000,%ebx
1:  cmp $__bss_end,%ebx
    jae 4f
    mov %ebx,%ecx
    shr $12,%ecx
    mov %ebx,%eax
    or $1,%eax
    mov $0x80000000,%edx
    cmp $__text_start,%ebx
    jb 5f
    cmp $__text_end,%ebx
    jae 6f
    xor %edx,%edx
    jmp 5f
6:  cmp $__data_start,%ebx
    jb 5f
    or $2,%eax
5:  mov %eax,pt(,%ecx,8)
    mov %edx,pt+4(,%ecx,8)
    add $4096,%ebx
    jmp 1b
4:
    mov %cr4,%eax
    or $0x20,%eax
    mov %eax,%cr4
    mov $pml4,%eax
    mov %eax,%cr3
    mov $0xc0000080,%ecx
    rdmsr
    or $0x900,%eax            /* EFER.LME | EFER.NXE */
    wrmsr
    mov %cr0,%eax
    or $0x80010000,%eax       /* CR0.PG | CR0.WP */
    mov %eax,%cr0
    ljmp $0x08,$entry64
halt32:
    cli
    hlt
    jmp halt32
.code64
entry64:
    mov $0x10,%ax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    lea stack_top(%rip),%rsp
    and $-16,%rsp
    /* Fail-closed default gates; timer IRQ is installed separately. */
    lea fault(%rip),%rax
    lea idt(%rip),%rdi
    mov $256,%ecx
2:  movw %ax,(%rdi)
    movw $8,2(%rdi)
    movb $0,4(%rdi)
    movb $0x8e,5(%rdi)
    mov %rax,%r8
    shr $16,%r8
    movw %r8w,6(%rdi)
    shr $16,%r8
    movl %r8d,8(%rdi)
    movl $0,12(%rdi)
    add $16,%rdi
    dec %ecx
    jnz 2b
    /* Override vector 14 with a dedicated page-fault gate. */
    lea page_fault(%rip),%rax
    lea idt+224(%rip),%rdi
    movw %ax,(%rdi)
    mov %rax,%r8
    shr $16,%r8
    movw %r8w,6(%rdi)
    shr $16,%r8
    movl %r8d,8(%rdi)
    /* Vector 32: legacy PIC IRQ0, lab-only PIT timer. */
    lea timer_irq(%rip),%rax
    lea idt+512(%rip),%rdi
    movw %ax,(%rdi)
    mov %rax,%r8
    shr $16,%r8
    movw %r8w,6(%rdi)
    shr $16,%r8
    movl %r8d,8(%rdi)
    lidt idt_ptr(%rip)
    call rust_entry
    jmp fault

/* Legacy PC test only: remap both PICs, mask all except IRQ0, PIT mode 2.
 * Run with IF=0 at entry and leave IF=0, PIC fully masked at return.
 * No interrupt handler calls Rust or schedules a task.
 */
.global bee_timer_probe
bee_timer_probe:
    cli
    movq $0,irq_ticks(%rip)
    mov $0xff,%al
    outb %al,$0x21
    outb %al,$0xa1
    mov $0x11,%al
    outb %al,$0x20
    outb %al,$0xa0
    mov $0x20,%al
    outb %al,$0x21
    mov $0x28,%al
    outb %al,$0xa1
    mov $4,%al
    outb %al,$0x21
    mov $2,%al
    outb %al,$0xa1
    mov $1,%al
    outb %al,$0x21
    outb %al,$0xa1
    mov $0xff,%al
    outb %al,$0xa1
    outb %al,$0x21
    mov $0x34,%al
    outb %al,$0x43
    mov $0x9c,%al             /* divisor 11932: about 100 Hz */
    outb %al,$0x40
    mov $0x2e,%al
    outb %al,$0x40
    mov $0xfe,%al
    outb %al,$0x21
8:  sti
    hlt
    cli
    cmpq $3,irq_ticks(%rip)
    jb 8b
    mov $0xff,%al
    outb %al,$0x21
    mov irq_ticks(%rip),%rax
    ret

timer_irq:
    push %rax
    incq irq_ticks(%rip)
    mov $0x20,%al
    outb %al,$0x20
    pop %rax
    iretq

/* SysV64 cooperative stack dispatch, no suspended task context.
 * (stack_top, entry, runtime, args) -> callback result.
 * r12 is callee-saved by Rust; preserve it on the original stack.
 * IRQs remain disabled. No unwinding may cross this boundary.
 */
.global bee_run_task
bee_run_task:
    push %r12
    mov %rsp,%r12
    mov %rdi,%rsp
    and $-16,%rsp
    mov %rsi,%rax
    mov %rdx,%rdi
    mov %rcx,%rsi
    call *%rax
    mov %r12,%rsp
    pop %r12
    ret

/* G04B.1: fixed ring-3 witnesses, not a general user loader.
 * Separate writable GDT for LTR busy bit, TSS RSP0, dedicated entry stack.
 * All other leaves remain supervisor-only. No IRQs or DMA in this lab.
 */
.global bee_user_probe
bee_user_probe:
    cli
    mov %rsp,user_saved_rsp(%rip)
    lea user_tss(%rip),%rax
    lea user_gdt+40(%rip),%rdi
    movw $103,(%rdi)
    movw %ax,2(%rdi)
    shr $16,%rax
    movb %al,4(%rdi)
    movb $0x89,5(%rdi)
    movb $0,6(%rdi)
    movb %ah,7(%rdi)
    shr $16,%rax
    movl %eax,8(%rdi)
    lea user_entry_stack_top(%rip),%rax
    mov %rax,user_tss+4(%rip)
    movw $104,user_tss+102(%rip)
    lgdt user_gdt_ptr(%rip)
    mov $0x28,%ax
    ltr %ax
    /* Install DPL3 interrupt gate and precise user fault gates. */
    lea user_syscall(%rip),%rax
    lea idt+2048(%rip),%rdi
    mov $0xee,%edx
    call user_gate
    lea user_gp(%rip),%rax
    lea idt+208(%rip),%rdi
    mov $0x8e,%edx
    call user_gate
    lea user_pf(%rip),%rax
    lea idt+224(%rip),%rdi
    call user_gate
    orq $4,pml4(%rip)
    orq $4,pdpt(%rip)
    orq $4,pd(%rip)
    lea user_code(%rip),%rax
    shr $12,%rax
    lea pt(%rip),%rdx
    orq $4,(%rdx,%rax,8)
    lea user_stack(%rip),%rax
    shr $12,%rax
    orq $4,(%rdx,%rax,8)
    mov %cr3,%rax
    mov %rax,%cr3
    movq $0,user_phase(%rip)
    lea user_code(%rip),%rax
user_enter:
    pushq $0x23
    lea user_stack_top(%rip),%rcx
    push %rcx
    pushq $2
    pushq $0x1b
    push %rax
    iretq
user_gate:
    movw %ax,(%rdi)
    movw $8,2(%rdi)
    movb $0,4(%rdi)
    movb %dl,5(%rdi)
    shr $16,%rax
    movw %ax,6(%rdi)
    shr $16,%rax
    movl %eax,8(%rdi)
    movl $0,12(%rdi)
    ret
user_syscall:
    cmpq $0,user_phase(%rip)
    jne fault
    cmpq $0x1b,8(%rsp)
    jne fault
    cmpq $0x23,32(%rsp)
    jne fault
    lea user_after_int(%rip),%rcx
    cmp %rcx,(%rsp)
    jne fault
    cmp $0x424545,%eax
    jne fault
    movq $1,user_phase(%rip)
    iretq
user_gp:
    cmpq $1,user_phase(%rip)
    jne fault
    cmpq $0,(%rsp)
    jne fault
    cmpq $0x1b,16(%rsp)
    jne fault
    lea user_cli(%rip),%rax
    cmp %rax,8(%rsp)
    jne fault
    movq $2,user_phase(%rip)
    lea user_read(%rip),%rax
    mov %rax,8(%rsp)
    add $8,%rsp
    iretq
user_pf:
    cmpq $0x1b,16(%rsp)
    jne fault
    mov %cr2,%rax
    cmpq $2,user_phase(%rip)
    jne 9f
    cmpq $5,(%rsp)
    jne fault
    lea pml4(%rip),%rcx
    cmp %rcx,%rax
    jne fault
    lea user_read(%rip),%rcx
    cmp %rcx,8(%rsp)
    jne fault
    movq $3,user_phase(%rip)
    lea user_write(%rip),%rax
    mov %rax,8(%rsp)
    add $8,%rsp
    iretq
9:  cmpq $3,user_phase(%rip)
    jne fault
    cmpq $7,(%rsp)
    jne fault
    lea user_code(%rip),%rcx
    cmp %rcx,%rax
    jne fault
    lea user_write(%rip),%rcx
    cmp %rcx,8(%rsp)
    jne fault
    /* Restore supervisor-only mapping and original fault gates. */
    lea pt(%rip),%rdx
    lea user_code(%rip),%rax
    shr $12,%rax
    andq $-5,(%rdx,%rax,8)
    lea user_stack(%rip),%rax
    shr $12,%rax
    andq $-5,(%rdx,%rax,8)
    andq $-5,pml4(%rip)
    andq $-5,pdpt(%rip)
    andq $-5,pd(%rip)
    mov %cr3,%rax
    mov %rax,%cr3
    lea page_fault(%rip),%rax
    lea idt+224(%rip),%rdi
    mov $0x8e,%edx
    call user_gate
    lea fault(%rip),%rax
    lea idt+208(%rip),%rdi
    call user_gate
    lea fault(%rip),%rax
    lea idt+2048(%rip),%rdi
    call user_gate
    mov $0x10,%ax
    mov %ax,%ss
    mov %ax,%ds
    mov %ax,%es
    mov user_saved_rsp(%rip),%rsp
    mov $1,%eax
    ret

/* Entire dedicated RX page; no kernel instructions share its user leaf. */
.balign 4096
user_code:
    mov $0x424545,%eax
    int $0x80
user_after_int:
user_cli:
    cli
user_read:
    mov pml4(%rip),%rax
user_write:
    movb $0,user_code(%rip)
    ud2
.balign 4096

/* G04B.2a: two fixed domains, separate CR3 roots, shared RX witness.
 * Only the trusted kernel constructs mappings. No arbitrary user loader.
 * Each root maps its own data and stack at the same virtual addresses;
 * physical identity aliases remain supervisor-only. IRQs stay masked.
 */
.global bee_domain_probe
bee_domain_probe:
    cli
    push %rbx
    mov %rdi,domain_registry(%rip)
    lea domain_a_root(%rip),%rdi
    lea domain_a_data(%rip),%rsi
    call domain_setup
    lea domain_b_root(%rip),%rdi
    lea domain_b_data(%rip),%rsi
    call domain_setup
    movq $0x11,domain_a_data(%rip)
    movq $0x33,domain_b_data(%rip)
    lea domain_ist_top(%rip),%rax
    mov %rax,user_tss+36(%rip)   /* IST1, existing loaded TSS */
    lea domain_pf(%rip),%rax
    lea idt+224(%rip),%rdi
    mov $0x8e,%edx
    call user_gate
    movb $1,idt+228(%rip)
    lea domain_syscall(%rip),%rax
    lea idt+2048(%rip),%rdi
    mov $0xee,%edx
    call user_gate

    lea domain_a_root(%rip),%rdi
    lea domain_a_data(%rip),%rsi
    lea domain_b_data(%rip),%rdx
    call domain_run
    cmpq $0x12,domain_a_data(%rip)
    jne fault
    cmpq $0x33,domain_b_data(%rip)
    jne fault
    lea domain_b_root(%rip),%rdi
    lea domain_b_data(%rip),%rsi
    lea domain_a_data(%rip),%rdx
    call domain_run
    cmpq $0x12,domain_a_data(%rip)
    jne fault
    cmpq $0x34,domain_b_data(%rip)
    jne fault

    /* Restore base IDT, IST pointer and CR3. No user mapping in base root. */
    lea page_fault(%rip),%rax
    lea idt+224(%rip),%rdi
    mov $0x8e,%edx
    call user_gate
    lea fault(%rip),%rax
    lea idt+2048(%rip),%rdi
    call user_gate
    movq $0,user_tss+36(%rip)
    movq $0,domain_registry(%rip)
    movq $0,domain_current_root(%rip)
    mov $1,%eax
    pop %rbx
    ret

/* root layout: PML4, PDPT, PD, identity PT, private-window PT.
 * rdi=root, rsi=own data page, next physical page is own stack.
 */
domain_setup:
    mov %rdi,%r8
    mov %rsi,%r9
    xor %eax,%eax
    mov $(5*512),%ecx
    rep stosq
    lea 4096(%r8),%rax
    or $7,%rax
    mov %rax,(%r8)
    lea 8192(%r8),%rax
    or $7,%rax
    mov %rax,4096(%r8)
    lea 12288(%r8),%rax
    or $7,%rax
    mov %rax,8192(%r8)
    lea 16384(%r8),%rax
    or $7,%rax
    mov %rax,8200(%r8)
    lea pt(%rip),%rsi
    lea 12288(%r8),%rdi
    mov $512,%ecx
    rep movsq
    lea domain_code(%rip),%rax
    shr $12,%rax
    orq $4,12288(%r8,%rax,8)
    /* Guard IST's physical identity stack in both domain roots. */
    lea domain_ist_guard_lo(%rip),%rax
    shr $12,%rax
    movq $0,12288(%r8,%rax,8)
    lea domain_ist_guard_hi(%rip),%rax
    shr $12,%rax
    movq $0,12288(%r8,%rax,8)
    /* User RW/NX mappings. 0x201000 and 0x203000 stay absent. */
    mov %r9,%rax
    or $7,%rax
    bts $63,%rax
    mov %rax,16384(%r8)
    add $4096,%rax
    mov %rax,16400(%r8)
    ret

domain_run:
    mov %rsp,domain_resume_rsp(%rip)
    mov %rdi,domain_current_root(%rip)
    mov %rsi,domain_own(%rip)
    mov %rdx,domain_peer(%rip)
    push %rdi
    push %rsi
    push %rdx
    mov %rdi,%rsi
    mov domain_registry(%rip),%rdi
    call bee_domain_activate
    pop %rdx
    pop %rsi
    pop %rdi
    test %rax,%rax
    jz fault
    mov %rax,%r11
    mov %rdx,%rbx
    mov (%rsi),%r10
    movq $0,domain_phase(%rip)
    mov %rdi,%cr3
    pushq $0x23
    pushq $0x203000
    pushq $2
    pushq $0x1b
    lea domain_code(%rip),%rax
    push %rax
    iretq

/* Check actual active root and exact hardware IST fault frame. */
domain_pf:
    mov %cr3,%rax
    cmp domain_current_root(%rip),%rax
    jne fault
    lea domain_ist_stack(%rip),%rax
    cmp %rax,%rsp
    jb fault
    lea domain_ist_top-48(%rip),%rax
    cmp %rax,%rsp
    ja fault
    cmpq $0x1b,16(%rsp)
    jne fault
    cmpq $0x23,40(%rsp)
    jne fault
    mov %cr2,%rax
    mov domain_phase(%rip),%rcx
    cmp $0,%rcx
    je domain_pf_read
    cmp $1,%rcx
    je domain_pf_write
    cmp $2,%rcx
    je domain_pf_exec
    cmp $3,%rcx
    je domain_pf_guard
    jmp fault
domain_pf_read:
    cmpq $5,(%rsp)
    jne fault
    cmp domain_peer(%rip),%rax
    jne fault
    lea domain_read_peer(%rip),%rcx
    cmp %rcx,8(%rsp)
    jne fault
    lea domain_write_peer(%rip),%rcx
    jmp domain_pf_resume
domain_pf_write:
    cmpq $7,(%rsp)
    jne fault
    cmp domain_peer(%rip),%rax
    jne fault
    lea domain_write_peer(%rip),%rcx
    cmp %rcx,8(%rsp)
    jne fault
    lea domain_exec_peer(%rip),%rcx
    jmp domain_pf_resume
domain_pf_exec:
    cmpq $0x15,(%rsp)
    jne fault
    cmp domain_peer(%rip),%rax
    jne fault
    cmp %rax,8(%rsp)
    jne fault
    lea domain_guard(%rip),%rcx
    jmp domain_pf_resume
domain_pf_guard:
    cmpq $4,(%rsp)
    jne fault
    cmp $0x201000,%rax
    jne fault
    lea domain_guard(%rip),%rcx
    cmp %rcx,8(%rsp)
    jne fault
    lea domain_forged_call(%rip),%rcx
domain_pf_resume:
    incq domain_phase(%rip)
    mov %rcx,8(%rsp)
    add $8,%rsp
    iretq

/* Narrow read-only lab syscall. Validate the entire nonempty data span
 * before dereferencing; no general ABI or capability dispatch yet.
 */
domain_syscall:
    mov %cr3,%rax
    cmp domain_current_root(%rip),%rax
    jne fault
    cmpq $0x1b,8(%rsp)
    jne fault
    cmpq $0x23,32(%rsp)
    jne fault
    cmpq $0x203000,24(%rsp)
    jne fault
    /* Rust validates the namespace and full span before dereference.
     * The CPL3 frame is 40 bytes; three pushes align the SysV call. */
    push %rdi
    push %rsi
    push %r11
    mov %rsi,%r8
    mov %rdi,%rcx
    mov %r11,%rdx
    mov %rax,%rsi
    mov domain_registry(%rip),%rdi
    call bee_domain_authorize
    pop %r11
    pop %rsi
    pop %rdi
    cmp $-2,%rax
    je domain_bad_cap
    cmp $-1,%rax
    je domain_bad_span
    test %rax,%rax
    jne fault
    cmpq $7,domain_phase(%rip)
    jne fault
    lea domain_valid_return(%rip),%rax
    cmp %rax,(%rsp)
    jne fault
    cmp $0x200000,%rdi
    jne fault
    cmp $8,%rsi
    jne fault
    mov (%rdi),%rax
    mov domain_own(%rip),%rcx
    cmp (%rcx),%rax
    jne fault
    lea pml4(%rip),%rax
    mov %rax,%cr3
    mov $0x10,%ax
    mov %ax,%ss
    mov %ax,%ds
    mov %ax,%es
    mov domain_resume_rsp(%rip),%rsp
    sub $8,%rsp
    mov domain_registry(%rip),%rdi
    mov domain_current_root(%rip),%rsi
    call bee_domain_deactivate
    add $8,%rsp
    cmp $1,%rax
    jne fault
    ret
domain_bad_cap:
    cmpq $4,domain_phase(%rip)
    jne 1f
    lea domain_forged_return(%rip),%rax
    jmp 2f
1:  cmpq $5,domain_phase(%rip)
    jne fault
    lea domain_stale_return(%rip),%rax
2:  cmp %rax,(%rsp)
    jne fault
    incq domain_phase(%rip)
    mov $-2,%rax
    iretq
domain_bad_span:
    cmpq $6,domain_phase(%rip)
    jne fault
    lea domain_invalid_return(%rip),%rax
    cmp %rax,(%rsp)
    jne fault
    incq domain_phase(%rip)
    mov $-1,%rax
    iretq

.balign 4096
domain_code:
    push %r10
    pop %rax
    cmp %r10,%rax
    jne domain_user_fail
    mov $0x200000,%edi
    cmp (%rdi),%r10
    jne domain_user_fail
    incq (%rdi)
domain_read_peer:
    mov (%rbx),%rax
domain_write_peer:
    movb $0,(%rbx)
domain_exec_peer:
    jmp *%rbx
domain_guard:
    mov 0x201000,%rax
domain_forged_call:
    /* Present the other domain's handle with an otherwise valid span. */
    xor $3,%r11
    mov $0x200000,%edi
    mov $8,%esi
    int $0x80
domain_forged_return:
    cmp $-2,%rax
    jne domain_user_fail
    xor $3,%r11
    movabs $0x100000000,%rax
    sub %rax,%r11           /* previous generation */
    mov $0x200000,%edi
    mov $8,%esi
    int $0x80
domain_stale_return:
    cmp $-2,%rax
    jne domain_user_fail
    movabs $0x100000000,%rax
    add %rax,%r11
domain_invalid_call:
    mov $0x200fff,%edi
    mov $8,%esi
    int $0x80
domain_invalid_return:
    cmp $-1,%rax
    jne domain_user_fail
    mov $0x200000,%edi
    mov $8,%esi
    int $0x80
domain_valid_return:
domain_user_fail:
    ud2
.balign 4096


/* G04B.3a: fixed two-domain timer preemption witness.
 * Complete integer context (15 GPRs + five-word CPL3 IRET frame).
 * Save legacy x87/SSE state with FXSAVE64; AVX/XSAVE remains disabled.
 * No arbitrary user loader or kernel preemption; BSP, legacy PIT only.
 */
.global bee_preempt_probe
bee_preempt_probe:
    cli
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    mov %rsp,preempt_return_rsp(%rip)
    mov %cr0,%rax
    mov %rax,preempt_saved_cr0(%rip)
    mov %cr4,%rax
    mov %rax,preempt_saved_cr4(%rip)
    /* Require FXSR, SSE and SSE2. CPUID clobbers only saved/caller regs. */
    mov $1,%eax
    cpuid
    and $0x07000000,%edx
    cmp $0x07000000,%edx
    jne fault
    mov %cr0,%rax
    and $-13,%rax          /* clear EM and TS */
    or $2,%rax             /* MP */
    mov %rax,%cr0
    mov %cr4,%rax
    btr $18,%rax           /* no OSXSAVE/AVX in this witness */
    or $0x600,%rax         /* OSFXSR | OSXMMEXCPT */
    mov %rax,%cr4
    fxsave64 preempt_fx_kernel(%rip)
    lea preempt_fx_a(%rip),%rdi
    mov $128,%ecx
    xor %eax,%eax
    rep stosq
    movw $0x037f,preempt_fx_a(%rip)
    movl $0x1f80,preempt_fx_a+24(%rip)
    movw $0x037f,preempt_fx_b(%rip)
    movl $0x1f80,preempt_fx_b+24(%rip)
    lea domain_a_root(%rip),%rdi
    lea domain_a_data(%rip),%rsi
    call domain_setup
    lea domain_a_root(%rip),%rdi
    call preempt_map_code
    lea domain_b_root(%rip),%rdi
    lea domain_b_data(%rip),%rsi
    call domain_setup
    lea domain_b_root(%rip),%rdi
    call preempt_map_code
    movq $0x1234,domain_a_data(%rip)
    movq $0x5678,domain_b_data(%rip)
    movq $0,domain_a_data+8(%rip)
    movq $0,domain_b_data+8(%rip)
    lea preempt_ctx_a(%rip),%rdi
    mov $40,%ecx
    xor %eax,%eax
    rep stosq
    lea preempt_ctx_a(%rip),%rdi
    call preempt_init_frame
    lea preempt_ctx_b(%rip),%rdi
    call preempt_init_frame
    movq $0,preempt_current(%rip)
    movq $0,preempt_ticks(%rip)
    lea preempt_irq(%rip),%rax
    lea idt+512(%rip),%rdi
    mov $0x8e,%edx
    call user_gate
    /* Reprogram PIT mode 2, divisor 11932. PIC was remapped earlier. */
    mov $0x34,%al
    outb %al,$0x43
    mov $0x9c,%al
    outb %al,$0x40
    mov $0x2e,%al
    outb %al,$0x40
    mov $0xfe,%al
    outb %al,$0x21
    fxrstor64 preempt_fx_a(%rip)
    lea domain_a_root(%rip),%rax
    mov %rax,%cr3
    lea preempt_ctx_a(%rip),%rsp
    jmp preempt_restore

preempt_map_code:
    lea domain_code(%rip),%rax
    shr $12,%rax
    andq $-5,12288(%rdi,%rax,8)
    lea preempt_code(%rip),%rax
    shr $12,%rax
    orq $4,12288(%rdi,%rax,8)
    ret

preempt_init_frame:
    lea preempt_code(%rip),%rax
    mov %rax,120(%rdi)
    movq $0x1b,128(%rdi)
    movq $0x202,136(%rdi)
    movq $0x203000,144(%rdi)
    movq $0x23,152(%rdi)
    ret

preempt_irq:
    push %rax
    push %rbx
    push %rcx
    push %rdx
    push %rsi
    push %rdi
    push %rbp
    push %r8
    push %r9
    push %r10
    push %r11
    push %r12
    push %r13
    push %r14
    push %r15
    cld
    cmpq $0x1b,128(%rsp)
    jne fault
    cmpq $0x23,152(%rsp)
    jne fault
    mov 144(%rsp),%rax
    cmp $0x202000,%rax
    jb fault
    cmp $0x203000,%rax
    ja fault
    mov 120(%rsp),%rax
    lea preempt_code(%rip),%rcx
    cmp %rcx,%rax
    jb fault
    lea preempt_code_end(%rip),%rcx
    cmp %rcx,%rax
    jae fault
    mov %cr3,%rax
    cmpq $0,preempt_current(%rip)
    jne preempt_from_b
    lea domain_a_root(%rip),%rcx
    cmp %rcx,%rax
    jne fault
    lea preempt_ctx_a(%rip),%rdi
    lea preempt_ctx_b(%rip),%r8
    lea domain_b_root(%rip),%r9
    fxsave64 preempt_fx_a(%rip)
    lea preempt_fx_b(%rip),%r10
    jmp preempt_save
preempt_from_b:
    cmpq $1,preempt_current(%rip)
    jne fault
    lea domain_b_root(%rip),%rcx
    cmp %rcx,%rax
    jne fault
    lea preempt_ctx_b(%rip),%rdi
    lea preempt_ctx_a(%rip),%r8
    lea domain_a_root(%rip),%r9
    fxsave64 preempt_fx_b(%rip)
    lea preempt_fx_a(%rip),%r10
preempt_save:
    mov %rsp,%rsi
    mov $20,%ecx
    rep movsq
    mov $0x20,%al
    outb %al,$0x20
    incq preempt_ticks(%rip)
    cmpq $8,preempt_ticks(%rip)
    je preempt_finish
    xorq $1,preempt_current(%rip)
    mov %r9,%cr3
    fxrstor64 (%r10)
    mov %r8,%rsp
preempt_restore:
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %r11
    pop %r10
    pop %r9
    pop %r8
    pop %rbp
    pop %rdi
    pop %rsi
    pop %rdx
    pop %rcx
    pop %rbx
    pop %rax
    iretq

preempt_finish:
    mov $0xff,%al
    outb %al,$0x21
    lea pml4(%rip),%rax
    mov %rax,%cr3
    fxrstor64 preempt_fx_kernel(%rip)
    mov preempt_saved_cr4(%rip),%rax
    mov %rax,%cr4
    mov preempt_saved_cr0(%rip),%rax
    mov %rax,%cr0
    mov preempt_return_rsp(%rip),%rsp
    lea timer_irq(%rip),%rax
    lea idt+512(%rip),%rdi
    mov $0x8e,%edx
    call user_gate
    cmpq $0x1234,domain_a_data(%rip)
    jne fault
    cmpq $0x5678,domain_b_data(%rip)
    jne fault
    cmpq $0,domain_a_data+8(%rip)
    je fault
    cmpq $0,domain_b_data+8(%rip)
    je fault
    /* Both saved integer contexts carry their distinct private tokens. */
    cmpq $0x1234,preempt_ctx_a+104(%rip) /* RBX */
    jne fault
    cmpq $0x5678,preempt_ctx_b+104(%rip)
    jne fault
    /* FXSAVE64 XMM0 starts at offset 160; XMM15 at 400. */
    cmpq $0x1234,preempt_fx_a+160(%rip)
    jne fault
    cmpq $0x5678,preempt_fx_b+160(%rip)
    jne fault
    cmpq $0x1234,preempt_fx_a+400(%rip)
    jne fault
    cmpq $0x5678,preempt_fx_b+400(%rip)
    jne fault
    mov $1,%eax
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    ret

.balign 4096
preempt_code:
    mov $0x200000,%edi
    mov (%rdi),%rbx
    mov %rbx,%r12
    not %r12
    movq %rbx,%xmm0
    movq %rbx,%xmm15
    /* x87 stack also carries a private integer token. */
    fildq (%rdi)
preempt_loop:
    cmp (%rdi),%rbx
    jne preempt_user_fail
    mov %r12,%rax
    not %rax
    cmp %rbx,%rax
    jne preempt_user_fail
    push %rbx
    pop %r13
    cmp %rbx,%r13
    jne preempt_user_fail
    movq %xmm0,%rax
    cmp %rbx,%rax
    jne preempt_user_fail
    movq %xmm15,%rax
    cmp %rbx,%rax
    jne preempt_user_fail
    sub $8,%rsp
    fistpq (%rsp)
    cmp (%rsp),%rbx
    jne preempt_user_fail
    fildq (%rsp)
    add $8,%rsp
    incq 8(%rdi)
    pause
    jmp preempt_loop
preempt_user_fail:
    ud2
preempt_code_end:
.balign 4096


/* G04C.1: QEMU pc/xAPIC-only AP startup and acknowledged shootdown.
 * Only enabled in explicit 2/4-vCPU images, contiguous APIC IDs 0..N-1.
 * 0x8000 trampoline is reserved by this laboratory profile, not a general
 * firmware allocation. No arbitrary service or device is active.
 */
.ifndef BEE_VTD_LAB
.set BEE_VTD_LAB,0
.endif
.if BEE_VTD_LAB != 0 && BEE_VTD_LAB != 1 && BEE_VTD_LAB != 2
.error "invalid VT-d lab flag"
.endif
.global bee_vtd_fixture
bee_vtd_fixture:
    mov $BEE_VTD_LAB,%eax
    ret

.global bee_smp_expected
bee_smp_expected:
.if BEE_FAULT_TEST == 6
    mov $2,%eax
.elseif BEE_FAULT_TEST == 7 || BEE_FAULT_TEST == 8
    mov $4,%eax
.else
    xor %eax,%eax
.endif
    ret

.global bee_smp_probe
bee_smp_probe:
.if BEE_FAULT_TEST >= 6
    cli
    push %rbx
    push %r12
    push %r13
    push %r14
    push %r15
    /* Inputs: trusted Rust MADT IDs, BSP first, count. */
.if BEE_FAULT_TEST == 6
    cmp $2,%rsi
.else
    cmp $4,%rsi
.endif
    jne fault
    mov (%rdi),%eax
    mov %eax,ap_ids(%rip)
    mov %rsi,ap_count(%rip)
    mov $1,%eax
    cpuid
    bt $9,%edx
    jnc fault
    shr $24,%ebx
    cmp ap_ids(%rip),%bl
    jne fault
    mov $0x1b,%ecx
    rdmsr
    test %edx,%edx
    jne fault
    and $0xfffffeff,%eax   /* ignore BSP bit (8) only */
    cmp $0xfee00800,%eax  /* enabled xAPIC, not x2APIC */
    jne fault
    movq $0,ap_ready(%rip)
    movq $0,ap_ack(%rip)
    movq $0,ap_counter(%rip)
    movq $0,ap_guard_normal(%rip)
    movq $0,ap_guard_ist(%rip)
    movq $0,ap_work_go(%rip)
    movq $0,ap_work_done(%rip)
    movq $0x1234,ap_old_page(%rip)
    movq $0x5678,ap_new_page(%rip)

    /* Private AP hierarchy. No user-accessible leaf or broad identity map. */
    lea ap_root(%rip),%rdi
    mov $(5*512),%ecx
    xor %eax,%eax
    rep stosq
    lea ap_root(%rip),%r8
    lea 4096(%r8),%rax
    or $3,%rax
    mov %rax,(%r8)
    lea 8192(%r8),%rax
    or $3,%rax
    mov %rax,4096(%r8)
    lea 12288(%r8),%rax
    or $3,%rax
    mov %rax,8192(%r8)
    lea 16384(%r8),%rax
    or $3,%rax
    mov %rax,8200(%r8)
    lea pt(%rip),%rsi
    lea 12288(%r8),%rdi
    mov $512,%ecx
    rep movsq
    /* Each AP has 32 KiB of reserved stack space:
     * guard, normal(2 pages), guard, IST(2 pages), guard, guard.
     * Remove all four guard leaves before any AP enters this root. */
    lea ap_stacks(%rip),%rax
    mov $3,%ecx
1:  mov %rax,%rdx
    shr $12,%rdx
    movq $0,12288(%r8,%rdx,8)
    movq $0,12312(%r8,%rdx,8)
    movq $0,12336(%r8,%rdx,8)
    movq $0,12344(%r8,%rdx,8)
    add $32768,%rax
    loop 1b
    movq $0x8001,12288+64(%r8)  /* RX trampoline in AP root only */
    mov $0xfee0001b,%eax
    bts $63,%rax
    mov %rax,16384(%r8)        /* APIC MMIO UC, supervisor RW/NX */
    lea ap_old_page(%rip),%rax
    or $1,%rax
    bts $63,%rax
    mov %rax,16392(%r8)        /* test VA 0x201000, R/NX */

    /* Copy trampoline through temporary supervisor RW/NX mapping. */
    cmpq $0,scratch_pt(%rip)
    jne fault
    mov $0x8003,%eax
    bts $63,%rax
    mov %rax,scratch_pt(%rip)
    invlpg 0x200000
    mov $0x200000,%edi
    mov $512,%ecx
    xor %eax,%eax
    rep stosq
    mov $0x200000,%edi
    lea ap_trampoline(%rip),%rsi
    mov $(ap_trampoline_end-ap_trampoline),%ecx
    test %ecx,%ecx
    jz fault
    cmp $4096,%ecx
    ja fault
    rep movsb
    movq $0,scratch_pt(%rip)
    invlpg 0x200000

    lea ap_ipi(%rip),%rax
    lea idt+3856(%rip),%rdi   /* vector 0xf1 */
    mov $0x8e,%edx
    call user_gate
    lea ap_spurious(%rip),%rax
    lea idt+4080(%rip),%rdi
    call user_gate
    mov $0xfee0001b,%eax
    bts $63,%rax
    mov %rax,scratch_pt(%rip)
    invlpg 0x200000
    movl $0x1ff,0x2000f0
    movl $0,0x200080
    mov $1,%r12d
.if BEE_FAULT_TEST == 6
    mov $1,%r13d
    mov $2,%r14d
.else
    mov $3,%r13d
    mov $14,%r14d
.endif
ap_launch_next:
    lea ap_ids(%rip),%rax
    movzbl (%rax,%r12),%edi
    mov $0xc500,%esi          /* directed INIT assert, level */
    call ap_send
    call ap_delay
    lea ap_ids(%rip),%rax
    movzbl (%rax,%r12),%edi
    mov $0x8500,%esi          /* INIT deassert */
    call ap_send
    call ap_delay
    lea ap_ids(%rip),%rax
    movzbl (%rax,%r12),%edi
    mov $0x608,%esi           /* SIPI vector 8 -> physical 0x8000 */
    call ap_send
    call ap_delay
    bt %r12,ap_ready(%rip)
    jc ap_launched
    lea ap_ids(%rip),%rax
    movzbl (%rax,%r12),%edi
    mov $0x608,%esi
    call ap_send
    mov $20000000,%ecx
ap_wait_ready:
    bt %r12,ap_ready(%rip)
    jc ap_launched
    pause
    loop ap_wait_ready
    jmp fault
ap_launched:
    inc %r12d
    cmp %r13d,%r12d
    jbe ap_launch_next
    cmp %r14,ap_ready(%rip)
    jne fault
    cmp %r14,ap_guard_normal(%rip)
    jne fault
    cmp %r14,ap_guard_ist(%rip)
    jne fault
    /* All APs have reached their private stacks; release concurrent
     * trusted kernel work, then the BSP joins as logical CPU zero. */
    lock orq $1,ap_work_go(%rip)
    xor %edi,%edi
    lea scratch_pt+128(%rip),%rsi
    call bee_smp_worker
    cmp $1,%rax
    jne fault
    mov $100000000,%ecx
ap_wait_work:
    cmp %r14,ap_work_done(%rip)
    je ap_work_complete
    pause
    loop ap_wait_work
    jmp fault
ap_work_complete:
    /* All CPU-local temporary leaves must have been removed. */
    cmpq $0,scratch_pt+128(%rip)
    jne fault
    lea ap_root+16384+128(%rip),%rax
    mov $4,%ecx
1:  cmpq $0,(%rax)
    jne fault
    add $8,%rax
    loop 1b
    /* Start the CPU-only revocation transaction before replacing the leaf. */
    mov %r14,%rdi
    call bee_revoke_begin
    cmp $1,%rax
    jne fault
    lea ap_new_page(%rip),%rax
    or $1,%rax
    bts $63,%rax
    mov %rax,ap_root+16392(%rip)
    mfence
    mov $1,%r12d
ap_shoot_next:
    lea ap_ids(%rip),%rax
    movzbl (%rax,%r12),%edi
    mov $0xf1,%esi
    call ap_send
    inc %r12d
    cmp %r13d,%r12d
    jbe ap_shoot_next
    mov $20000000,%ecx
ap_wait_ack:
    cmp %r14,ap_ack(%rip)
    je ap_all_acked
    pause
    loop ap_wait_ack
.if BEE_FAULT_TEST == 8
    cmpq $6,ap_ack(%rip)
    jne fault
    mov $1,%edi
    lea ap_old_page(%rip),%rsi
    call bee_revoke_finish
    cmp $2,%rax
    jne fault
    mov $2,%r15d
    jmp ap_complete
.else
    jmp fault
.endif
ap_all_acked:
.if BEE_FAULT_TEST == 8
    jmp fault
.endif
    xor %edi,%edi
    lea ap_old_page(%rip),%rsi
    call bee_revoke_finish
    cmp $1,%rax
    jne fault
    mov $1,%r15d
ap_complete:
    mov %r13,%rax
    shl $10,%rax
    cmp %rax,ap_counter(%rip)
    jne fault
    /* No further work on APs; they halt with IF=0 after acknowledgement.
     * Keep their private root and test frames reserved until QEMU exits.
     */
    movl $0xff,0x2000f0
    movq $0,scratch_pt(%rip)
    invlpg 0x200000
    mov %r15d,%eax
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbx
    ret

/* bounded xAPIC ICR delivery status, destination from trusted lab ID. */
ap_send:
    mov $2000000,%ecx
1:  testl $0x1000,0x200300
    jz 2f
    pause
    loop 1b
    jmp fault
2:  shl $24,%edi
    mov %edi,0x200310
    mov %esi,0x200300
    mov $2000000,%ecx
3:  testl $0x1000,0x200300
    jz 4f
    pause
    loop 3b
    jmp fault
4:  ret

/* PIT channel 2 one-shot (~10 ms), bounded, speaker disabled. */
ap_delay:
    inb $0x61,%al
    and $0xfc,%al
    outb %al,$0x61
    mov $0xb0,%al
    outb %al,$0x43
    mov $0x9c,%al
    outb %al,$0x42
    mov $0x2e,%al
    outb %al,$0x42
    inb $0x61,%al
    or $1,%al
    outb %al,$0x61
    mov $10000000,%ecx
1:  inb $0x61,%al
    test $0x20,%al
    jnz 2f
    pause
    loop 1b
    jmp fault
2:  ret

/* AP enters here in long mode, no inherited BSP stack. */
ap_kernel_entry:
    cli
    cld
    mov $0x10,%ax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    mov $1,%eax
    cpuid
    shr $24,%ebx
    /* Convert actual APIC ID to bounded logical stack/bitmap slot. */
    lea ap_ids(%rip),%rax
    mov $1,%r12d
1:  cmp ap_count(%rip),%r12
    jae fault
    cmp (%rax,%r12),%bl
    je 2f
    inc %r12d
    jmp 1b
2:
    /* r12: logical slot 1..3; r13: own stack reservation base.
     * r14 and r15 retain own GDT and IDT bases, respectively. */
    lea ap_stacks(%rip),%r13
    lea -1(%r12),%rax
    shl $15,%rax
    add %rax,%r13
    lea 0x3000(%r13),%rsp
    lea ap_gdts(%rip),%r14
    lea -1(%r12),%rax
    shl $6,%rax
    add %rax,%r14
    lea ap_tsses(%rip),%r10
    lea -1(%r12),%rax
    shl $7,%rax
    add %rax,%r10
    lea ap_idts(%rip),%r15
    lea -1(%r12),%rax
    shl $12,%rax
    add %rax,%r15

    /* Private writable GDT: flat code/data and a 64-bit TSS descriptor.
     * Copy original kernel descriptors, not another AP's busy TSS. */
    lea ap_gdt(%rip),%rsi
    mov %r14,%rdi
    mov $4,%ecx
    rep movsq
    mov %r10,%rdi
    xor %eax,%eax
    mov $16,%ecx
    rep stosq
    mov %rsp,4(%r10)           /* RSP0 */
    lea 0x6000(%r13),%rax
    mov %rax,36(%r10)          /* IST1 */
    movw $104,102(%r10)        /* no I/O bitmap */
    mov %r10,%rax
    movw $103,32(%r14)
    movw %ax,34(%r14)
    shr $16,%rax
    movb %al,36(%r14)
    movb $0x89,37(%r14)
    movb $0,38(%r14)
    mov %rax,%rdx
    shr $8,%rdx
    movb %dl,39(%r14)
    shr $16,%rax
    movl %eax,40(%r14)
    movl $0,44(%r14)
    sub $16,%rsp
    movw $47,(%rsp)
    mov %r14,2(%rsp)
    lgdt (%rsp)
    mov $0x20,%ax
    ltr %ax
    str %ax
    cmp $0x20,%ax
    jne fault
    sgdt (%rsp)
    cmpw $47,(%rsp)
    jne fault
    cmp %r14,2(%rsp)
    jne fault
    testb $2,37(%r14)         /* LTR must set busy bit */
    jz fault

    /* Private IDT; both expected #PF and shootdown IPI use IST1.
     * Default unexpected exceptions retain the global fail-closed handler. */
    lea idt(%rip),%rsi
    mov %r15,%rdi
    mov $512,%ecx
    rep movsq
    lea ap_guard_fault(%rip),%rax
    lea 224(%r15),%rdi
    mov $0x8e,%edx
    call user_gate
    movb $1,228(%r15)
    movb $1,3860(%r15)
    movw $4095,(%rsp)
    mov %r15,2(%rsp)
    lidt (%rsp)
    sidt (%rsp)
    cmpw $4095,(%rsp)
    jne fault
    cmp %r15,2(%rsp)
    jne fault
    add $16,%rsp

    /* Fault on actual unmapped normal and IST lower guards.
     * Both must arrive on this AP's dedicated IST stack. */
    mov %r13,%rax
ap_guard_normal_insn:
    mov (%rax),%rcx
    jmp fault
ap_guard_normal_resume:
    lea 0x3000(%r13),%rax
ap_guard_ist_insn:
    mov (%rax),%rcx
    jmp fault
ap_guard_ist_resume:
    mov %cr3,%rax
    lea ap_root(%rip),%rcx
    cmp %rcx,%rax
    jne fault
    mov %cr0,%rax
    bt $16,%rax
    jnc fault
    movl $0x1ff,0x2000f0
    movl $0,0x200080
    cmpq $0x1234,0x201000
    jne fault
    mov $1024,%ecx
1:  lock incq ap_counter(%rip)
    loop 1b
    lock btsq %r12,ap_ready(%rip)
    jc fault
    mov $100000000,%ecx
1:  cmpq $1,ap_work_go(%rip)
    je 2f
    pause
    loop 1b
    jmp fault
2:  mov %r12,%rdi
    lea ap_root+16384+128(%rip),%rsi
    lea (%rsi,%r12,8),%rsi
    call bee_smp_worker
    cmp $1,%rax
    jne fault
    lock btsq %r12,ap_work_done(%rip)
    jc fault
.if BEE_FAULT_TEST == 8
    cmp $3,%r12
    jne 3f
    /* Deliberately never service the shootdown IPI. */
    cli
4:  hlt
    jmp 4b
3:
.endif
    /* IRQ handler invalidates and observes the replacement translation. */
    sti
2:  hlt
    jmp 2b

/* Precise same-CPL fault on IST1: error, RIP, CS, flags, old RSP, SS.
 * Three saved registers add 24 bytes. No register survives clobbered. */
ap_guard_fault:
    push %rax
    push %rcx
    push %rdx
    lea 0x6000-72(%r13),%rax
    cmp %rax,%rsp
    jne fault
    cmpq $0,24(%rsp)
    jne fault
    cmpq $8,40(%rsp)
    jne fault
    lea 0x3000(%r13),%rax
    cmp %rax,56(%rsp)
    jne fault
    mov %cr2,%rax
    lea ap_guard_normal_insn(%rip),%rcx
    cmp %rcx,32(%rsp)
    jne 1f
    cmp %r13,%rax
    jne fault
    lock btsq %r12,ap_guard_normal(%rip)
    jc fault
    lea ap_guard_normal_resume(%rip),%rdx
    jmp 2f
1:  lea ap_guard_ist_insn(%rip),%rcx
    cmp %rcx,32(%rsp)
    jne fault
    lea 0x3000(%r13),%rcx
    cmp %rcx,%rax
    jne fault
    lock btsq %r12,ap_guard_ist(%rip)
    jc fault
    lea ap_guard_ist_resume(%rip),%rdx
2:  mov %rdx,32(%rsp)
    pop %rdx
    pop %rcx
    pop %rax
    add $8,%rsp
    iretq

ap_ipi:
    push %rax
    push %rcx
    lea 0x6000-56(%r13),%rax
    cmp %rax,%rsp
    jne fault
    cmpq $8,24(%rsp)
    jne fault
    lea 0x3000(%r13),%rax
    cmp %rax,40(%rsp)
    jne fault
    mov %cr3,%rax
    lea ap_root(%rip),%rcx
    cmp %rcx,%rax
    jne fault
    invlpg 0x201000
    cmpq $0x5678,0x201000
    jne fault
    movl $0,0x2000b0
    /* Clear saved IF: after IRET the AP stays halted, no further work. */
    andq $-513,32(%rsp)       /* two pushed regs + RIP, CS, RFLAGS */
    push %rdx
    push %rsi
    push %rdi
    push %r8
    push %r9
    push %r10
    push %r11
    mov %r12,%rdi
    call bee_revoke_ack
    cmp $1,%rax
    jne fault
    pop %r11
    pop %r10
    pop %r9
    pop %r8
    pop %rdi
    pop %rsi
    pop %rdx
    lock btsq %r12,ap_ack(%rip)
    jc fault
    pop %rcx
    pop %rax
    iretq
ap_spurious:
    iretq

/* Position-independent low trampoline with fixed laboratory physical base.
 * All absolute external symbols are resolved by the original linker.
 */
.balign 16
ap_trampoline:
.code16
    cli
    cld
    mov %cs,%ax
    mov %ax,%ds
    lgdt (ap_gdtr-ap_trampoline)
    mov %cr0,%eax
    or $1,%eax
    mov %eax,%cr0
    ljmpl $0x18,$(0x8000+ap_pm-ap_trampoline)
.code32
ap_pm:
    mov $0x10,%ax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    mov %cr4,%eax
    or $0x20,%eax
    mov %eax,%cr4
    mov $ap_root,%eax
    mov %eax,%cr3
    mov $0xc0000080,%ecx
    rdmsr
    or $0x900,%eax
    wrmsr
    mov %cr0,%eax
    or $0x80010000,%eax
    mov %eax,%cr0
    ljmpl $0x08,$(0x8000+ap_lm-ap_trampoline)
.code64
ap_lm:
    movabs $ap_kernel_entry,%rax
    jmp *%rax
.balign 8
ap_gdt:
    .quad 0,0x00af9b000000ffff,0x00cf93000000ffff,0x00cf9b000000ffff
ap_gdt_end:
ap_gdtr:
    .word ap_gdt_end-ap_gdt-1
    .long 0x8000+ap_gdt-ap_trampoline
ap_trampoline_end:
.else
    xor %eax,%eax
    ret
.endif

/* Separate test images; arm only immediately before the deliberate access. */
.global bee_fault_probe
bee_fault_probe:
.if BEE_FAULT_TEST == 1
    lea _start(%rip),%rax
    movb $1,probe_armed(%rip)
probe_instruction:
    movb $0xfa,(%rax)
.elseif BEE_FAULT_TEST == 2
    lea nx_probe(%rip),%rax
    movb $1,probe_armed(%rip)
    call *%rax
.elseif BEE_FAULT_TEST == 3
    xor %eax,%eax
    movb $1,probe_armed(%rip)
probe_instruction:
    mov (%rax),%al
.elseif BEE_FAULT_TEST == 4
    lea ro_probe(%rip),%rax
    movb $1,probe_armed(%rip)
probe_instruction:
    movb $0x42,(%rax)
.else
    ret
.endif
    jmp fault               /* Returning from a forbidden access is failure. */

page_fault:
.if BEE_FAULT_TEST == 0 || BEE_FAULT_TEST == 5 || BEE_FAULT_TEST >= 6
    jmp fault
.else
    cmpb $1,probe_armed(%rip)
    jne fault
    mov %cr2,%rax
.if BEE_FAULT_TEST == 1
    lea _start(%rip),%rcx
    cmpq $3,(%rsp)          /* P=1 W=1 U=0, supervisor write */
.elseif BEE_FAULT_TEST == 2
    lea nx_probe(%rip),%rcx
    cmpq $0x11,(%rsp)       /* P=1 I/D=1, instruction fetch */
.elseif BEE_FAULT_TEST == 3
    xor %ecx,%ecx
    cmpq $0,(%rsp)          /* P=0, supervisor read */
.elseif BEE_FAULT_TEST == 4
    lea ro_probe(%rip),%rcx
    cmpq $3,(%rsp)
.endif
    jne fault
    cmp %rcx,%rax
    jne fault
.if BEE_FAULT_TEST != 2
    lea probe_instruction(%rip),%rcx
.endif
    cmp %rcx,8(%rsp)        /* Saved RIP must match the precise probe. */
    jne fault
    mov $0xf4,%dx
    mov $(0x20+BEE_FAULT_TEST),%eax
    outl %eax,%dx
    jmp fault
.endif
fault:
    cli
    mov $0xf4,%dx
    mov $0x11,%eax
    outl %eax,%dx
3:  hlt
    jmp 3b
.section .rodata,"a",@progbits
.align 8
gdt:
    /* Set accessed bits before the GDT becomes read-only. */
    .quad 0,0x00af9b000000ffff,0x00cf93000000ffff,0x00cf9b000000ffff
gdt_end:
gdt_ptr:
    .word gdt_end-gdt-1
    .long gdt
idt_ptr:
    .word 4095
    .quad idt
ro_probe: .byte 0x42
.section .data,"aw",@progbits
nx_probe: .byte 0xc3         /* RET if NX is incorrectly absent. */
probe_armed: .byte 0
.align 8
user_gdt:
    .quad 0,0x00af9b000000ffff,0x00cf93000000ffff,0x00affb000000ffff,0x00cff3000000ffff,0,0
user_gdt_end:
user_gdt_ptr:
    .word user_gdt_end-user_gdt-1
    .quad user_gdt
.section .bss,"aw",@nobits
.align 4096
 .global pml4,pdpt,pd,pt,scratch_pt
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
pt: .skip 4096
scratch_pt: .skip 4096
idt: .skip 4096
.align 16
stack: .skip 32768
stack_top:
.align 8
.global boot_mmap_len,boot_mmap
boot_mmap_len: .skip 4
boot_mmap: .skip 4096
.align 8
irq_ticks: .skip 8
.align 4096
.global task_stack_a,task_stack_a_top,task_stack_b,task_stack_b_top
task_stack_a: .skip 16384
task_stack_a_top:
task_stack_b: .skip 16384
task_stack_b_top:
.align 4096
user_stack: .skip 4096
user_stack_top:
user_entry_stack: .skip 16384
user_entry_stack_top:
.align 16
user_tss: .skip 104
.align 8
user_saved_rsp: .skip 8
user_phase: .skip 8

/* Dedicated static lab pages; no general physical allocator integration. */
.balign 4096
.global domain_a_root,domain_b_root,domain_a_data,domain_b_data
domain_a_root: .skip 20480
domain_b_root: .skip 20480
domain_a_data: .skip 4096
domain_a_stack: .skip 4096
domain_b_data: .skip 4096
domain_b_stack: .skip 4096
domain_ist_guard_lo: .skip 4096
domain_ist_stack: .skip 16384
domain_ist_top:
domain_ist_guard_hi: .skip 4096
.balign 8
domain_resume_rsp: .skip 8
domain_current_root: .skip 8
domain_own: .skip 8
domain_peer: .skip 8
domain_phase: .skip 8
domain_registry: .skip 8

.balign 16
preempt_ctx_a: .skip 160
preempt_ctx_b: .skip 160
preempt_return_rsp: .skip 8
preempt_saved_cr0: .skip 8
preempt_saved_cr4: .skip 8
preempt_current: .skip 8
preempt_ticks: .skip 8
.balign 16
preempt_fx_a: .skip 512
preempt_fx_b: .skip 512
preempt_fx_kernel: .skip 512

.if BEE_FAULT_TEST >= 6
.balign 4096
ap_root: .skip 20480
ap_old_page: .skip 4096
ap_new_page: .skip 4096
ap_stacks: .skip 98304
.balign 4096
ap_idts: .skip 12288
.balign 64
ap_gdts: .skip 192
.balign 128
ap_tsses: .skip 384
.balign 8
ap_ready: .skip 8
ap_ack: .skip 8
ap_counter: .skip 8
ap_guard_normal: .skip 8
ap_guard_ist: .skip 8
ap_work_go: .skip 8
ap_work_done: .skip 8
ap_count: .skip 8
ap_ids: .skip 4
.endif
.section .note.GNU-stack,"",@progbits
