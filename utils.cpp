#include "includes.hpp"

void utils::hook_import(void* from_module, const char* module_name, const char* function_name, void* new_function, void** original) {
	HMODULE base = GetModuleHandleA(module_name);

	if (!base)
		return;

	auto dos_headers = (PIMAGE_DOS_HEADER)base;
	auto nt_headers = (PIMAGE_NT_HEADERS)((BYTE*)base + dos_headers->e_lfanew);

	auto& import_dir = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	if (!import_dir.VirtualAddress) return;

	auto import_desc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)base + import_dir.VirtualAddress);

	while (import_desc->Name) {
		const char* imported_module_name = (const char*)((BYTE*)base + import_desc->Name);

		HMODULE imported_module_base = GetModuleHandleA(imported_module_name);

		if (!imported_module_base) {
			imported_module_base = LoadLibraryA(imported_module_name);

			if (!imported_module_base) {
				import_desc++;
				continue;
			}
		}

		auto thunk = (PIMAGE_THUNK_DATA)((BYTE*)base + import_desc->OriginalFirstThunk);
		auto iat = (PIMAGE_THUNK_DATA)((BYTE*)base + import_desc->FirstThunk);

		if (!import_desc->OriginalFirstThunk)
			thunk = iat;

		while (thunk->u1.AddressOfData) {
			if (!(thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
				auto import_by_name = (PIMAGE_IMPORT_BY_NAME)((BYTE*)base + thunk->u1.AddressOfData);

				if (iat->u1.Function == (uintptr_t)new_function)
					break;

				if (strcmp((char*)import_by_name->Name, function_name) == 0) {
					DWORD old_protect;
					*original = (void*)iat->u1.Function;
					if (VirtualProtect(&iat->u1.Function, sizeof(void*), PAGE_EXECUTE_READWRITE, &old_protect)) {
						iat->u1.Function = (uintptr_t)new_function;
						VirtualProtect(&iat->u1.Function, sizeof(void*), old_protect, &old_protect);
					}
					return;
				}
			}
			++thunk;
			++iat;
		}

		++import_desc;
	}
}