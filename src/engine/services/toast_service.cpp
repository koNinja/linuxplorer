#include <engine/services/profile_runtime.hpp>
#include <engine/services/toast_service.hpp>
#include <engine/contexts/notification_context.hpp>
#include <engine/exceptions/error_categories.hpp>

#include <array>
#include <chrono>
#include <format>
#include <ranges>

#include <quill/LogMacros.h>

#define TO_WSTRING(x)	L#x
#define WSTRINGIFY(x)	TO_WSTRING(x)

namespace linuxplorer::engine::services {
	win32::unique_event_handle toast_service::s_stop_event{};
	std::thread toast_service::s_thread{};

	quill::Logger* toast_service::s_logger{};
	std::unordered_map<std::uint64_t, toast_service::notification_completion_information> toast_service::s_completion_states{};
	std::atomic<toast_service_state> toast_service::s_state{ toast_service_state::pending };

	void toast_service::thread_main() {
		this_t::try_initialize_toast_backend_this_thread();

		this_t::s_state = toast_service_state::running;
		const auto& enqueued_event = contexts::notification_context::get_event();
		std::array<::HANDLE, 2> handles = { this_t::s_stop_event.get() , enqueued_event.get() };

		while (true) {
			auto response = ::WaitForMultipleObjects(handles.size(), handles.data(), false, INFINITE);
			switch (response) {
			case WAIT_OBJECT_0:
			{
				std::this_thread::sleep_for(std::chrono::milliseconds(100));
				if (this_t::can_respond_stop()) {
					LOG_INFO(this_t::s_logger, "A stop request received. Stopping the toast service...");
					this_t::s_state = toast_service_state::stopped;
					return;
				}
				else [[fallthrough]];
			}
			case WAIT_OBJECT_0 + 1:
			{
				this_t::on_notification_requested();
				break;
			}
			case WAIT_FAILED:
			{
				std::error_code ec(::GetLastError(), std::system_category());
				LOG_CRITICAL(
					this_t::s_logger,
					"Failed to wait for the events. (Win32: {}({}))",
					ec.message(),
					ec.value()
				);
				this_t::s_state = toast_service_state::stopped;
				return;
			}
			default:
				break;
			}
		}
	}

	void toast_service::on_notification_requested() {
		auto notification = contexts::notification_context::dequeue_notification();
		if (!notification) return;
		auto handler_ptr = notification->release_handler().release();
		this_t::s_completion_states[notification->get_id()].m_state = notification->get_completion_state();
		this_t::s_completion_states[notification->get_id()].m_timestamp = std::chrono::steady_clock::now();
		WinToastLib::WinToast::WinToastError error;

		auto toast_id = WinToastLib::WinToast::instance()->showToast(notification->get_template(), handler_ptr, &error);
		if (toast_id < 0) {
			std::error_code ec(error, exceptions::wintoast_category());
			LOG_ERROR(this_t::s_logger, "Failed to issue a toast notification #{}. (WinToast: {}({}))", notification->get_id(), ec.message(), ec.value());
		}
		else {
			LOG_INFO(this_t::s_logger, "Issued a toast notification #{} successfully.", notification->get_id());
		}
	}

	bool toast_service::can_respond_stop() {
		if (!contexts::notification_context::is_notification_empty()) return false;

		auto now = std::chrono::steady_clock::now();

		for (const auto& [i, stat] : this_t::s_completion_states) {
			if (!stat.m_state.expired() && stat.m_state.lock()->get() == models::notification::notification_state::pending) {
				auto dur = now - stat.m_timestamp;
				if (dur < this_t::s_timeout) return false;
			}
		}

		return true;
	}

	void toast_service::start() {
		if (this_t::s_state != toast_service_state::pending) return;

		this_t::s_thread = std::thread(&toast_service::thread_main);
		::SetThreadDescription(this_t::s_thread.native_handle(), L"Toast Service");
	}

	toast_service_state toast_service::get_state(std::memory_order order) noexcept {
		return this_t::s_state.load(order);
	}

	void toast_service::request_stop() noexcept {
		if (this_t::s_stop_event) {
			::SetEvent(this_t::s_stop_event.get());
		}
	}

	void toast_service::wait() noexcept {
		if (this_t::s_thread.joinable()) {
			this_t::s_thread.join();
		}
	}

	bool toast_service::try_initialize_toast_backend_this_thread() {
		if (!WinToastLib::WinToast::isCompatible() || WinToastLib::WinToast::instance()->isInitialized()) return false;

		this_t::s_stop_event = ::CreateEventW(nullptr, true, false, nullptr);
		if (!this_t::s_stop_event) return false;

		auto now_sec = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
		std::chrono::zoned_time zt(std::chrono::current_zone(), now_sec);
		auto log_file_suffix = std::format(L"{:%Y_%m_%d_%H_%M_%S_%Z}", zt);
		auto relative_path = std::format(L"toast_{}.log", log_file_suffix);
		auto logger_name = std::format(L"{}::toast", WSTRINGIFY(LINUXPLORER_LOGGING_DOMAIN));

		this_t::s_logger = services::create_or_get_logger(relative_path, logger_name);

		WinToastLib::WinToast::instance()->setAppName(L"Linuxplorer");
		auto aumi = WinToastLib::WinToast::configureAUMI(
			WSTRINGIFY(LINUXPLORER_VENDOR_NAME),
			WSTRINGIFY(LINUXPLORER_PROJECT_NAME),
			WSTRINGIFY(LINUXPLORER_CLOUD_PROVIDER_NAME),
			WSTRINGIFY(LINUXPLORER_VERSION)
		);
		WinToastLib::WinToast::instance()->setAppUserModelId(aumi);

		return WinToastLib::WinToast::instance()->initialize();
	}
}