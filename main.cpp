#include "includes.hpp"
#include <psapi.h>
#pragma comment(lib, "psapi.lib")

void* map_vac_module(char* base, void* desired_base, bool should_snap_imports);
decltype(&map_vac_module) o_map_vac_module = nullptr;

void* map_vac_module(char* base, void* desired_base, bool should_snap_imports) {
	vac::imports::setup(reinterpret_cast<void*>(base));

	return o_map_vac_module(base, desired_base, should_snap_imports);
}

void __stdcall main(void* module) {
	if (!AllocConsole())
		return;

	FILE* f = nullptr;
	freopen_s(&f, "CONOUT$", "w", stdout);

	if (MH_Initialize() != MH_OK)
		return;

	utils::out_log.open("vac-logs.txt", std::ios::out | std::ios::app);

	auto _map_module = signature::find("SteamService.dll", "55 8B EC 8B 45 ? 83 EC ? B9").get<void*>();

	MH_CreateHook(_map_module, (void*)map_vac_module, (void**)&o_map_vac_module);
	MH_EnableHook(MH_ALL_HOOKS);
}

int __stdcall DllMain(HINSTANCE module, unsigned long reason, void* reserved) {
	if (reason == DLL_PROCESS_ATTACH) {
		CreateThread(nullptr, 0, LPTHREAD_START_ROUTINE(main), module, 0, nullptr);
	}

	return 1;
}