#pragma once 

struct hook_t {
	const char* dll;
	const char* func_name;
	void* fn;
	void* original;
};

inline std::vector<void*> g_hooks;

class iat_hook {
public:
	hook_t hk;

	iat_hook(void* fn) {
		g_hooks.push_back(std::forward<void*>(fn));
	}
};


namespace utils {
	inline std::ofstream out_log;

	inline std::string ws2s(const std::wstring& wstr) {
		int size_needed = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, nullptr, 0, nullptr, nullptr);
		if (size_needed <= 0) return {};
		std::string str(size_needed, 0);
		WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, &str[0], size_needed, nullptr, nullptr);
		str.pop_back(); // remove null terminator
		return str;
	}

	inline void log(const char* format, ...) {
		char buffer[1024];

		va_list args;
		va_start(args, format);
		vsnprintf(buffer, sizeof(buffer), format, args);
		va_end(args);

		std::string msg = "[-] " + std::string(buffer);

		out_log << msg << std::endl;
		printf("%s\n", msg.c_str());
	}

	void hook_import(void* from_module, const char* module_name, const char* function_name, void* new_function, void** original);
}

#define IMPORT(ret, convention, dll, name, args, ...)								  \
namespace hk {										 								  \
		namespace name {								 							  \
			ret convention hook(args, __VA_ARGS__);      							  \
			decltype(&hk::name::hook) original = nullptr;			 				  \
			void setup(void *base_address) {					     				  \
				utils::hook_import(base_address, dll, #name, hook, (void**)&original);\
			}																		  \
			iat_hook iat(reinterpret_cast<void*>(setup));	 						  \
		}																			  \
}																					  \
ret convention hk::name::hook(args, __VA_ARGS__)									  \

#define LOG(x, ...) utils::log(x, __VA_ARGS__)