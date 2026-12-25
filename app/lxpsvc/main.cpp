#include <engine/services/profile_runtime.hpp>
#include <vector>
#include <memory>

#include <objbase.h>

#include <engine/helpers/toast_helper.hpp>
#include <engine/services/toast_service.hpp>

#define TO_WSTRING(x)	L#x
#define WSTRINGIFY(x)	TO_WSTRING(x)

static int service_main() {
	constexpr const wchar_t* mutex_name = L"LinuxplorerAppServiceMutex";
	linuxplorer::engine::win32::unique_mutex_handle mutex = ::CreateMutexW(nullptr, true, mutex_name);
	if (::GetLastError() == ERROR_ALREADY_EXISTS || !mutex) {
		return 1;
	}

	try {
		linuxplorer::engine::win32::unique_event_handle termination_event = ::CreateEventW(nullptr, true, false, WSTRINGIFY(LINUXPLORER_APP_SERVICE_TERMINATE_EVENT_NAME));
		if (!termination_event) {
			std::error_code ec(::GetLastError(), std::system_category());
			linuxplorer::engine::helpers::show_toast(
				linuxplorer::engine::helpers::toast_images::error,
				"Failed to start the linuxplorer service\nFailed to create a termination event. (Win32: {}({}))",
				ec.message(),
				ec.value()
			);
			return 1;
		}
		
		std::vector<std::unique_ptr<linuxplorer::engine::services::profile_runtime>> runtimes;
		const auto& profiles = linuxplorer::util::config::profile_manager::enumerate();
		std::vector<::HANDLE> events;
		events.push_back(termination_event.get());

		for (const auto& profile : profiles) {
			auto runtime = std::make_unique<linuxplorer::engine::services::profile_runtime>(profile);
			runtime->start();
			events.push_back(runtime->get_death_event().get());
			runtimes.push_back(std::move(runtime));
		}

		std::size_t alive_runtimes = runtimes.size();
		if (alive_runtimes <= 0) return 0;
		
		while (true) {
			auto response = ::WaitForMultipleObjects(events.size(), events.data(), false, INFINITE);
			switch (response) {
			case WAIT_OBJECT_0:
			{
				for (auto& runtime : runtimes) {
					runtime->request_stop();
				}

				for (auto& runtime : runtimes) {
					runtime->wait();
				}
				return 0;
			}
			case WAIT_FAILED:
			{
				std::error_code ec(::GetLastError(), std::system_category());
				linuxplorer::engine::helpers::show_toast(
					linuxplorer::engine::helpers::toast_images::error,
					"Failed to start the linuxplorer service\nFailed to wait for the termination event. (Win32: {}({}))",
					ec.message(),
					ec.value()
				);
				return 1;
			}
			default:
			{
				runtimes[response - 1]->request_stop();
				runtimes[response - 1]->wait();
				if (--alive_runtimes <= 0) {
					return 0;
				}
				break;
			}
			}
		}
	}
	catch (const linuxplorer::util::config::config_exception& e) {
		linuxplorer::engine::helpers::show_toast(
			linuxplorer::engine::helpers::toast_images::error,
			"Failed to start the linuxplorer service\nFailed to load profiles: {}",
			e.what()
		);
		return 1;
	}
	catch (...) {
		linuxplorer::engine::helpers::show_toast(
			linuxplorer::engine::helpers::toast_images::error,
			"Failed to start the linuxplorer service\nAn unexpected error has occurred in the application."
		);
		return 1;
	}

	return 0;
}

int APIENTRY wWinMain(::HINSTANCE hInstance, ::HINSTANCE, ::LPWSTR lpCmdLine, int nCmdShow) {
	linuxplorer::engine::services::try_initialize_logger_backend();
	linuxplorer::engine::services::toast_service::start();
	
	int exit_code = service_main();
	
	linuxplorer::engine::services::toast_service::request_stop();
	linuxplorer::engine::services::toast_service::wait();
	
	linuxplorer::engine::services::try_uninitialize_logger_backend();

	return exit_code;
}