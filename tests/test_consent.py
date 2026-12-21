from pwrot.dom import PageOps


class FakeLocator:
    def __init__(self, page, selector):
        self.page = page
        self.selector = selector

    @property
    def first(self):
        return self

    def count(self):
        return 1 if self.selector in self.page.visible else 0

    def is_visible(self):
        return self.selector in self.page.visible

    def click(self, timeout=None):
        self.page.clicks.append(self.selector)
        self.page.visible.discard(self.selector)


class FakePage:
    def __init__(self, visible=()):
        self.visible = set(visible)
        self.clicks = []

    def locator(self, selector):
        return FakeLocator(self, selector)


def test_dismiss_consent_clicks_reject_button():
    page = FakePage(visible={"#onetrust-reject-all-handler"})
    assert PageOps(page).dismiss_consent() is True
    assert page.clicks == ["#onetrust-reject-all-handler"]


def test_dismiss_consent_without_banner_is_noop():
    page = FakePage()
    assert PageOps(page).dismiss_consent() is False
    assert page.clicks == []


def test_click_id_dismisses_banner_first():
    target = '[data-pwrot-id="11"]'
    page = FakePage(visible={"#onetrust-reject-all-handler", target})
    PageOps(page).click_id(11)
    assert page.clicks == ["#onetrust-reject-all-handler", target]
