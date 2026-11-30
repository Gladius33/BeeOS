ENTRY(_start)
OUTPUT_FORMAT(elf64-x86-64)
SECTIONS {
  . = 0x100000;
  .multiboot : { KEEP(*(.multiboot)) }
  .text ALIGN(0x1000) : { *(.text .text.*) }
  .rodata ALIGN(0x1000) : { *(.rodata .rodata.*) }
  .data ALIGN(0x1000) : { *(.data .data.*) *(.got .got.*) BYTE(0) }
  __load_end = .;
  .bss ALIGN(0x1000) (NOLOAD) : { *(COMMON) *(.bss .bss.*) }
  __bss_end = .;
  /DISCARD/ : { *(.comment) *(.note.*) *(.eh_frame*) }
  ASSERT(__bss_end < 0x40000000, "bootstrap exceeds identity map")
}
