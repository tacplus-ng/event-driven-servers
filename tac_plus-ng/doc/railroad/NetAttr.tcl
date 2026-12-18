# HostAttr
set all_graphs {
  tac_plus-ng/NetAttr
  {or
    {line
      'address
      { or
        {line
          '= CIDR
        }
        {line
          'file
	  {optx
            {or
              'mandatory
              'optional
	    }
	  }
          '= filePath
        }
      }
    }
    {line
      'parent '= netName
    }
    NetDecl
  }
}
