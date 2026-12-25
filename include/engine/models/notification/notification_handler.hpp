#ifndef LINUXPLORER_ENGINE_NOTIFICATION_HANDLER_HPP_
#define LINUXPLORER_ENGINE_NOTIFICATION_HANDLER_HPP_

#include <engine/enginefwd.hpp>

#include <wintoastlib.h>

namespace linuxplorer::engine::models::notification {
	enum class notification_state {
		pending,
		activated,
		dismissed,
		failed
	};

	class LINUXPLORER_ENGINE_API notification_completion_state {
	private:
		std::atomic<notification_state> m_state = notification_state::pending;
	public:
		notification_completion_state() = default;
		notification_completion_state(const notification_completion_state& lhs) = delete;
		notification_completion_state(notification_completion_state&& rhs) = default;

		notification_state get(std::memory_order order = std::memory_order::acquire) const noexcept;
		void set(notification_state new_state, std::memory_order order = std::memory_order::release) noexcept;
		void wait(std::memory_order order = std::memory_order::acquire) noexcept;
	};

	class LINUXPLORER_ENGINE_API notification_handler : public WinToastLib::IWinToastHandler {
	private:
		void toastActivated() const override;
		void toastActivated(int actionIndex) const override;
		void toastActivated(std::wstring response) const override;
		void toastDismissed(WinToastLib::IWinToastHandler::WinToastDismissalReason state) const override;
		void toastFailed() const override;
	private:
		std::shared_ptr<notification_completion_state> m_completion_state;
	protected:
		virtual void on_activated() const {}
		virtual void on_activated(int action_index) const {}
		virtual void on_activated(std::wstring response) const {}
		virtual void on_dismissed(WinToastLib::IWinToastHandler::WinToastDismissalReason state) const {}
		virtual void on_failed() const {}
	public:
		void supersede_completion_state(std::weak_ptr<notification_completion_state> completion_state) noexcept;
	};
}

#endif //LINUXPLORER_ENGINE_NOTIFICATION_HANDLER_HPP_