/* Original Bee OS laboratory bootstrap, adapted from v0.4.7.
 * Multiboot 1 raw image; temporary 1 GiB RWX identity map.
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
    /* Explicitly clear all early page tables. */
    mov $pml4,%edi
    xor %eax,%eax
    mov $(3*4096/4),%ecx
    rep stosl
    mov $pdpt,%eax
    or $3,%eax
    mov %eax,pml4
    mov $pd,%eax
    or $3,%eax
    mov %eax,pdpt
    xor %ecx,%ecx
1:  mov %ecx,%eax
    shl $21,%eax
    or $0x83,%eax
    mov %eax,pd(,%ecx,8)
    inc %ecx
    cmp $512,%ecx
    jb 1b
    mov %cr4,%eax
    or $0x20,%eax
    mov %eax,%cr4
    mov $pml4,%eax
    mov %eax,%cr3
    mov $0xc0000080,%ecx
    rdmsr
    or $0x100,%eax
    wrmsr
    mov %cr0,%eax
    or $0x80000000,%eax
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
    lidt idt_ptr(%rip)
    call rust_entry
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
    .quad 0,0x00af9a000000ffff,0x00cf92000000ffff,0x00cf9a000000ffff
gdt_end:
gdt_ptr:
    .word gdt_end-gdt-1
    .long gdt
idt_ptr:
    .word 4095
    .quad idt
.section .bss,"aw",@nobits
.align 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
idt: .skip 4096
.align 16
stack: .skip 32768
stack_top:
.section .note.GNU-stack,"",@progbits
