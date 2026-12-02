#pragma once

#include "uitypes.h"
#include <QString>
#include <vector>

// Profiles describe new interpreters. Live sessions retain the profile they were
// created with, independently of profile edits and console tab lifetime.
struct BINARYNINJAUIAPI ScriptingProfile
{
	QString id;
	QString name;
	QString provider;
	QString startupCode;
	bool remote = false;

	static ScriptingProfile ForProvider(const QString& provider);
	static std::vector<ScriptingProfile> GetList();
	static void SaveList(const std::vector<ScriptingProfile>& profiles);
	static ScriptingProfile ForSession(uint64_t session, const QString& provider);
	static void StartSession(uint64_t session, const ScriptingProfile& profile);
};
