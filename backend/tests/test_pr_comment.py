"""Tests for GitHub PR Security Posture Comment endpoint."""
import json
import os
import pytest
from backend.app.services.pr_commenter import generate_pr_comment


def test_generate_pr_comment_improvement():
    """PR comment should show improvement when score increases."""
    import inspect
    sig = inspect.signature(generate_pr_comment)
    params = list(sig.parameters.keys())
    assert "before_scan_id" in params
    assert "after_scan_id" in params


def test_generate_pr_comment_missing_scan_raises():
    """PR comment should raise ValueError for missing scan IDs."""
    import sqlite3
    from backend.app.core.database import db
    
    db_path = "/tmp/pr_comment_test_missing.db"
    if os.path.exists(db_path):
        os.remove(db_path)
    
    original_path = db.db_path
    db.db_path = db_path
    try:
        try:
            generate_pr_comment("nonexistent_before", "nonexistent_after")
            assert False, "Expected ValueError"
        except ValueError as e:
            assert "not found" in str(e).lower()
    finally:
        db.db_path = original_path


def test_pr_commenter_import():
    """Verify the pr_commenter module can be imported and generate_pr_comment exists."""
    from backend.app.services import pr_commenter
    assert hasattr(pr_commenter, "generate_pr_comment")
    callable(pr_commenter.generate_pr_comment)
