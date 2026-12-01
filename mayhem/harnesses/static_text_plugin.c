/*
 * static_text_plugin.c — link upstream's text output plugin (src/plugins/text.c, unmodified)
 * into the AFL-instrumented CLI tools and register it before main(), so the fuzzed tools do not
 * dlopen() any plugin at run time.
 *
 * Why: upstream's tools load their output formatters with dlopen() from PLUGINSDIR in
 * PEV_INITIALIZE. Under Mayhem every tool that does this (readpe, peres, pesec, pescan, pedis,
 * pepack) failed the startup smoketest ("target runs but does not seem to use the file input",
 * 0 edges), while pestr, the one tool that never loads plugins, fuzzed fine. build.sh leaves the
 * AFL prefix's plugins directory empty, so plugins_load_all() loads nothing and returns 0, and
 * output_init() finds this statically registered text format instead. The output is the same
 * text format the tools print by default; no parsing code is changed.
 */
#include "../../src/plugins/text.c"

__attribute__((constructor))
static void mayhem_register_static_text_plugin(void) {
	if (plugin_loaded() < 0 || plugin_initialize(pev_api_ptr()) < 0)
		abort();
}
