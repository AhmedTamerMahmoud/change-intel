"""Django routes and controls for the merge check (plan step 26.4)."""

from pathlib import Path

from change_intel import merge_django as D
from change_intel.merge_check import check_merge
from test_merge_check import make_repo

URLS = '''from django.contrib.auth.decorators import login_required, permission_required
from django.urls import path
from . import views
urlpatterns = [
    path("a/", views.a), path("b/", login_required(views.b)), path("c/", permission_required("x.y")(views.C.as_view())),
    path("d/", view=views.d), path("d2/", login_required(views.d)), path("sub/", include("sub.urls")),
]
router.register("things", views.ThingSet)
'''


def test_url_views_reads_wrappers_and_keeps_only_what_covers_every_path():
    assert D.url_views(URLS) == {"a": [], "b": ["login_required"], "C": ["permission_required"], "d": [], "ThingSet": []}
    assert D.url_views("def broken(") == {} and D.url_views(None) == {}


def test_controls_are_found_wherever_django_puts_them():
    src = '''
@login_required
@require_POST
def a(request): pass

@method_decorator(login_required, name="dispatch")
class B(View):
    def post(self, request): pass

class Base(LoginRequiredMixin, ListView): pass
class C(Base): pass

class D(APIView):
    permission_classes = [IsAuthenticated]
    def delete(self, request): pass

@csrf_exempt
@api_view(["GET", "POST"])
def e(request): pass

def helper(request): pass
'''
    r = D.routes(src, {n: [] for n in "aBCDe"})
    assert set(r) == set("aBCDe")
    assert {k: v["decos"] for k, v in r.items()} == {"a": ["login_required"], "B": ["login_required"], "C": ["login_required"],
                                                   "D": ["is_authenticated"], "e": []}
    assert r["a"]["methods"] == {"POST"} and r["B"]["methods"] == {"POST"} and r["C"]["methods"] == {"GET"}
    assert r["D"]["methods"] == {"DELETE"} and r["e"]["methods"] == {"GET", "POST"}


def test_a_view_whose_control_cannot_be_read_is_opaque_and_never_flagged():
    src = '''
class Own(ShopView): pass
def inline(request):
    if not request.user.is_authenticated: raise Http404
@login_not_required
def public(request): pass
class P(APIView):
    def get_permissions(self): return []
class Any(APIView):
    permission_classes = [AllowAny]
'''
    r = D.routes(src, {n: [] for n in ("Own", "inline", "public", "P", "Any")})
    assert all(v["opaque"] and D.has(v, "login_required") for v in r.values()) and len(r) == 5


def test_a_stronger_check_includes_the_login_but_not_the_other_way_round():
    staff = {"decos": ["staff_member_required"], "opaque": False}
    login = {"decos": ["login_required"], "opaque": False}
    assert D.has(staff, "login_required") and not D.has(login, "staff_member_required")


BASE = {"shop/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [\n    path('a', views.a),\n"
                        "    path('b', views.b),\n    path('c', views.c),\n]\n",
        "shop/views.py": "def a(request):\n    return 1\n\n\ndef b(request):\n    return 2\n\n\ndef c(request):\n    return 3\n"}


def _gaps(tmp_path: Path, a: dict, b: dict) -> list[dict]:
    r = check_merge(make_repo(tmp_path, BASE, a, b), "a", "b")
    return [f for f in r["findings"] if f["kind"] == "control_gap"]


def test_a_rollout_in_urls_meets_a_new_plain_view(tmp_path):
    wrapped = BASE["shop/urls.py"].replace("views.a)", "login_required(views.a))").replace("views.b)", "login_required(views.b))")
    new = {"shop/views.py": BASE["shop/views.py"] + "\n\ndef leak(request):\n    return 4\n",
           "shop/urls.py": BASE["shop/urls.py"].replace("]\n", "    path('leak', views.leak),\n]\n")}
    got = _gaps(tmp_path, {"shop/urls.py": wrapped}, new)
    assert len(got) == 1 and "`leak`" in got[0]["title"] and got[0]["evidence"][0]["file"] == "shop/views.py"
    assert got[0]["evidence"][0]["line"] == 13 and got[0]["category"] == "authorization"


def test_another_app_and_an_unrouted_helper_are_left_alone(tmp_path):
    rolled = BASE["shop/views.py"].replace("def a(", "@login_required\ndef a(").replace("def b(", "@login_required\ndef b(")
    other = {"blog/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('p', views.post)]\n",
             "blog/views.py": "def post(request):\n    return 1\n",
             "shop/views.py": BASE["shop/views.py"] + "\n\ndef helper(request):\n    return 4\n"}
    assert _gaps(tmp_path, {"shop/views.py": rolled}, other) == []
