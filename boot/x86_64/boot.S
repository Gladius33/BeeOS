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
    /* Every exception halts the laboratory image; no IRQs enabled. */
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
    lidt idt_ptr(%rip)
    call rust_entry
    jmp fault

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
.if BEE_FAULT_TEST == 0 || BEE_FAULT_TEST == 5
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
.section .note.GNU-stack,"",@progbits
