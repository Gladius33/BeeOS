ENTRY(_start)
OUTPUT_FORMAT(elf64-x86-64)
SECTIONS {
  . = 0x100000;
  .multiboot : { KEEP(*(.multiboot)) }
  .text ALIGN(0x1000) : {
    __text_start = .; *(.text .text.*) . = ALIGN(0x1000); __text_end = .;
  }
  .rodata ALIGN(0x1000) : { *(.rodata .rodata.* .srodata .srodata.*) }
  .data ALIGN(0x1000) : {
    __data_start = .; *(.data .data.* .sdata .sdata.*) *(.got .got.*) BYTE(0)
  }
  __load_end = .;
  .bss ALIGN(0x1000) (NOLOAD) : {
    *(COMMON) *(.bss .bss.* .sbss .sbss.*)
    . = ALIGN(0x1000); __bss_end = .;
  }
  /DISCARD/ : { *(.comment) *(.note.*) *(.eh_frame*) }
  ASSERT(__bss_end <= 0x200000, "bootstrap exceeds single 4 KiB page table")
  ASSERT(__text_end <= __data_start, "RX and RW overlap")
  ASSERT((__text_start & 0xfff) == 0 && (__text_end & 0xfff) == 0 && (__data_start & 0xfff) == 0, "unaligned protection boundary")
}
