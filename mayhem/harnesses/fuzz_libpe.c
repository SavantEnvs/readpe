/*
 * libFuzzer harness over libpe's public API (lib/libpe/include/libpe/pe.h).
 *
 * libpe has no in-memory loader: pe_load_file() opens and mmaps a path, exactly as
 * every readpe tool does. So each input is written to one private scratch file
 * (mkstemp under $TMPDIR, created once and truncated per input) and loaded from there.
 * The context is fully torn down by pe_unload() each iteration (it frees the cached
 * imports/exports/hashes), so no state survives between inputs.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libpe/pe.h>

static char g_path[4096];
static int g_fd = -1;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	const char *tmp = getenv("TMPDIR");
	if (tmp == NULL || *tmp == '\0')
		tmp = "/tmp";
	snprintf(g_path, sizeof(g_path), "%s/fuzz_libpe.XXXXXX", tmp);
	g_fd = mkstemp(g_path);
	if (g_fd < 0) {
		perror("mkstemp");
		abort();
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (ftruncate(g_fd, 0) != 0 || lseek(g_fd, 0, SEEK_SET) != 0)
		abort();
	size_t off = 0;
	while (off < size) {
		ssize_t n = write(g_fd, data + off, size - off);
		if (n <= 0)
			abort();
		off += (size_t)n;
	}

	pe_ctx_t ctx;
	memset(&ctx, 0, sizeof(ctx));
	if (pe_load_file(&ctx, g_path) != LIBPE_E_OK) {
		pe_unload(&ctx);
		return 0;
	}
	if (pe_parse(&ctx) != LIBPE_E_OK || !pe_is_pe(&ctx)) {
		pe_unload(&ctx);
		return 0;
	}

	(void)pe_is_dll(&ctx);
	(void)pe_is_exec(&ctx);
	(void)pe_use_rom_section_characteristic(&ctx);
	(void)pe_is_repro(&ctx);

	char name[64];
	uint16_t nsec = pe_sections_count(&ctx);
	IMAGE_SECTION_HEADER **sections = pe_sections(&ctx);
	for (uint16_t i = 0; sections != NULL && i < nsec; i++) {
		(void)pe_section_name(&ctx, sections[i], name, sizeof(name));
		(void)pe_rva2ofs(&ctx, sections[i]->VirtualAddress);
		(void)pe_ofs2rva(&ctx, sections[i]->PointerToRawData);
	}

	IMAGE_OPTIONAL_HEADER *opt = pe_optional(&ctx);
	if (opt != NULL) {
		uint64_t ep = opt->_32 ? opt->_32->AddressOfEntryPoint
		            : opt->_64 ? opt->_64->AddressOfEntryPoint : 0;
		(void)pe_rva2ofs(&ctx, ep);
	}

	(void)pe_imports(&ctx);
	(void)pe_exports(&ctx);
	/* pe_resources() is deliberately NOT called here; the `peres` target fuzzes it. libpe's
	 * resource walker (pe_resource_parse_nodes) follows directory offsets with no cycle check, so a
	 * self-referencing resource directory grows the node tree without bound (GBs of calloc'ed
	 * nodes, minutes per input). In-process that is an OOM on a large share of inputs, and
	 * Mayhem's triager, replaying such an input with no RSS limit, became unresponsive and failed
	 * every libpe run (has_critical_errors). peres is the only upstream caller of pe_resources. */

	/* The three hash getters cache their result in ctx; pe_unload frees them. */
	(void)pe_get_headers_hashes(&ctx);
	(void)pe_get_sections_hash(&ctx);
	(void)pe_get_file_hash(&ctx);
	free(pe_imphash(&ctx, LIBPE_IMPHASH_FLAVOR_MANDIANT));
	free(pe_imphash(&ctx, LIBPE_IMPHASH_FLAVOR_PEFILE));

	(void)pe_calculate_entropy_file(&ctx);
	(void)pe_fpu_trick(&ctx);
	(void)pe_get_cpl_analysis(&ctx);
	(void)pe_has_fake_entrypoint(&ctx);
	(void)pe_get_tls_callback(&ctx);

	pe_unload(&ctx);
	return 0;
}
